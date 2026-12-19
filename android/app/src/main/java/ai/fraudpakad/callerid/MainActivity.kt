package ai.fraudpakad.callerid

import android.Manifest
import android.app.Activity
import android.app.role.RoleManager
import android.content.pm.PackageManager
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import org.json.JSONObject

/** Setup and status screen. Plain framework views, built in code, so the app has no dependencies. */
class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var roleButton: Button
    private lateinit var notifButton: Button
    private lateinit var lookupResult: TextView

    private val roleManager by lazy { getSystemService(RoleManager::class.java) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = dp(20)
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }

        col.addView(text("🛡️ FraudPakad Caller ID", 26f, bold = true))
        col.addView(text(
            "Checks every unknown caller against numbers FraudPakad has caught. " +
                "Android doesn't let any app listen to your calls, so we never do. When a call sounds like a scam, " +
                "tap Shield: our voice agent calls you, you tap Merge, and it listens, warns you on the call, " +
                "and alerts your family.", 16f
        ))
        status = text("", 17f, bold = true).also { col.addView(it) }

        // 1. Pairing
        col.addView(heading("1. Link to your FraudPakad account"))
        col.addView(text("Sign in on the FraudPakad website, open your dashboard and tap “Get a code for the app”. Type the server address and the 6-digit code here.", 15f))
        val serverField = field("Server address", "https://…", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        val codeField = field("Pairing code", "6 digits", InputType.TYPE_CLASS_NUMBER)
        serverField.second.setText(Prefs.server(this))
        col.addView(serverField.first); col.addView(serverField.second)
        col.addView(codeField.first); col.addView(codeField.second)
        col.addView(button("Link this phone") {
            pair(serverField.second.text.toString().trim(), codeField.second.text.toString().trim())
        })

        // 2. Caller ID role
        col.addView(heading("2. Check incoming calls"))
        roleButton = button("Make FraudPakad your caller ID & spam app") {
            @Suppress("DEPRECATION")
            startActivityForResult(roleManager.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING), 1)
        }
        col.addView(roleButton)
        notifButton = button("Allow notifications") {
            if (Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
        }
        col.addView(notifButton)
        col.addView(Switch(this).apply {
            text = "Block numbers confirmed as scams automatically"
            textSize = 16f
            isChecked = Prefs.autoBlock(this@MainActivity)
            setPadding(0, dp(12), 0, dp(12))
            setOnCheckedChangeListener { _, on -> Prefs.setAutoBlock(this@MainActivity, on) }
        })

        // 3. Shield / lookup
        col.addView(heading("3. On a suspicious call"))
        col.addView(button("🛡️ Shield my current call") { shieldNow() })
        val lookupField = field("Check a number", "e.g. 98765 43210", InputType.TYPE_CLASS_PHONE)
        col.addView(lookupField.first); col.addView(lookupField.second)
        col.addView(button("Check") { lookup(lookupField.second.text.toString().trim()) })
        lookupResult = text("", 16f).also { col.addView(it) }

        col.addView(text("\nAlready paid a scammer? Call 1930 (National Cyber Crime Helpline) right away.", 15f, bold = true))
        setContentView(ScrollView(this).apply { addView(col) })
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: android.content.Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        refresh()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        refresh()
    }

    private fun refresh() {
        val roleHeld = roleManager.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING) &&
            roleManager.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)
        val notifOk = Build.VERSION.SDK_INT < 33 ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        roleButton.visibility = if (roleHeld) View.GONE else View.VISIBLE
        notifButton.visibility = if (notifOk) View.GONE else View.VISIBLE
        val lines = listOf(
            (if (Prefs.paired(this)) "✅ Linked" + Prefs.name(this).let { if (it.isEmpty()) "" else " as $it" } else "⬜ Not linked yet"),
            (if (roleHeld) "✅ Checking incoming calls" else "⬜ Not checking calls yet"),
            (if (notifOk) "✅ Notifications on" else "⬜ Notifications off"),
        )
        status.text = lines.joinToString("\n")
    }

    private fun pair(server: String, code: String) {
        if (!server.startsWith("https://") || code.length != 6) {
            status.text = "Enter the https:// server address and the 6-digit code from your dashboard."
            return
        }
        background({
            Api.request(this, "POST", "/api/app/pair", JSONObject().put("code", code), server = server)
        }) { r ->
            if (r.ok) {
                Prefs.savePairing(this, server, r.json.optString("token"), r.json.optString("name"))
                refresh()
            } else {
                status.text = r.json.optString("error", "Pairing failed (${r.code}).")
            }
        }
    }

    private fun shieldNow() {
        if (!Prefs.paired(this)) { status.text = "Link this phone first (step 1)."; return }
        background({ Api.request(this, "POST", "/api/app/shield", JSONObject()) }) { r ->
            lookupResult.text = r.json.optString("message", r.json.optString("error", "Something went wrong."))
        }
    }

    private fun lookup(number: String) {
        if (!Prefs.paired(this)) { status.text = "Link this phone first (step 1)."; return }
        if (number.isEmpty()) return
        background({ Api.request(this, "GET", "/api/app/lookup?number=" + Api.enc(number)) }) { r ->
            val j = r.json
            lookupResult.text = when {
                !r.ok -> j.optString("error", "Lookup failed (${r.code}).")
                j.optBoolean("known_scam") ->
                    "⚠️ ${j.optString("number")} is a reported scam number" +
                        j.optString("scam_type").let { if (it.isEmpty()) "." else ": $it." } +
                        "\nCaught by our agent ${j.optInt("agent_confirmed")}×, reported by users ${j.optInt("user_reports")}×."
                else -> "No reports for ${j.optString("number", number)}. Still be careful with anyone asking for money or OTP."
            }
        }
    }

    // ---------------------------------------------------------------- small helpers

    private fun <T> background(work: () -> T, done: (T) -> Unit) {
        Thread {
            val out = try { work() } catch (e: Exception) { null }
            runOnUiThread {
                @Suppress("UNCHECKED_CAST")
                if (out == null) status.text = "Couldn't reach the FraudPakad server. Check the address and your internet."
                else done(out as T)
            }
        }.start()
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun text(s: String, size: Float, bold: Boolean = false) = TextView(this).apply {
        text = s
        textSize = size
        setPadding(0, dp(6), 0, dp(6))
        if (bold) setTypeface(typeface, Typeface.BOLD)
    }

    private fun heading(s: String) = text(s, 20f, bold = true).apply {
        setPadding(0, dp(18), 0, dp(4))
        isAccessibilityHeading = true
    }

    private fun field(label: String, hint: String, type: Int): Pair<TextView, EditText> {
        val input = EditText(this).apply {
            this.hint = hint
            inputType = type
            textSize = 17f
            id = View.generateViewId()
        }
        val lbl = text(label, 15f).apply { labelFor = input.id }
        return lbl to input
    }

    private fun button(label: String, onClick: () -> Unit) = Button(this).apply {
        text = label
        textSize = 17f
        minHeight = dp(52)
        setOnClickListener { onClick() }
    }
}
