package ai.fraudpakad.callerid

import android.Manifest
import android.app.Activity
import android.app.role.RoleManager
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import org.json.JSONObject

/**
 * The whole FraudPakad app on one screen, built in code with plain framework views.
 *  - Signed out: sign in with your phone (FraudPakad calls you and reads a 6-digit code).
 *  - Signed in: 🛡️ Shield my call, setup (caller ID role, notifications, alerts), numbers you protect,
 *    incoming-call settings, sign out.
 */
class MainActivity : Activity() {
    private lateinit var root: LinearLayout
    private lateinit var status: TextView
    private var account: JSONObject? = null
    private var codePhone = "" // the number we just rang with a code

    private val roleManager by lazy { getSystemService(RoleManager::class.java) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = dp(20)
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }
        status = text("", 16f, bold = true).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        setContentView(ScrollView(this).apply { addView(root) })
        render()
    }

    override fun onResume() {
        super.onResume()
        if (Prefs.signedIn(this)) loadAccount() else render()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: android.content.Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        render()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (notificationsAllowed()) PushService.register(this)
        render()
    }

    private fun render() {
        root.removeAllViews()
        root.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(ImageView(this@MainActivity).apply {
                setImageResource(R.drawable.ic_logo)
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }, LinearLayout.LayoutParams(dp(40), dp(40)).apply { marginEnd = dp(10) })
            addView(text("FraudPakad", 28f, bold = true).apply { isAccessibilityHeading = true })
        })
        if (Prefs.signedIn(this)) renderHome() else renderSignIn()
        (status.parent as? LinearLayout)?.removeView(status)
        root.addView(status, if (Prefs.signedIn(this)) 3 else root.childCount)
        root.addView(text("\nAlready paid a scammer? Call 1930 (National Cyber Crime Helpline) right away.", 15f, bold = true))
    }

    // ---------------------------------------------------------------- signed out

    private fun renderSignIn() {
        root.addView(text(
            "Scam call? Tap Shield. FraudPakad calls you, you tap Merge, and our voice agent listens, " +
                "warns you on the call, and alerts your family.", 16f
        ))
        root.addView(heading("Sign in with your phone"))
        root.addView(text("We'll call this number and read out a 6-digit code. No password, no SMS.", 15f))

        val server = if (BuildConfig.SERVER_URL.isEmpty())
            field("Server address", "https://…", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
                .also { (l, e) -> e.setText(Prefs.server(this)); root.addView(l); root.addView(e) }.second
        else null
        val phone = field("Your mobile number", "98765 43210", InputType.TYPE_CLASS_PHONE)
        val name = field("Your name (optional)", "e.g. Ramesh", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_WORDS)
        root.addView(phone.first); root.addView(phone.second)
        root.addView(name.first); root.addView(name.second)
        phone.second.setText(codePhone)

        val code = field("6-digit code", "the code we read out", InputType.TYPE_CLASS_NUMBER)
        val signIn = button("Sign in") { verify(phone.second.text.toString(), code.second.text.toString(), name.second.text.toString()) }
        val codeViews = listOf(code.first, code.second, signIn)
        root.addView(button("📞 Call me with a code") {
            server?.let { Prefs.setServer(this, it.text.toString().trim()) }
            startCode(phone.second.text.toString()) { codeViews.forEach { v -> v.visibility = View.VISIBLE }; code.second.requestFocus() }
        })
        codeViews.forEach { root.addView(it); it.visibility = if (codePhone.isEmpty()) View.GONE else View.VISIBLE }
    }

    private fun startCode(phone: String, then: () -> Unit) {
        if (!Prefs.server(this).startsWith("https://")) { say("Enter the https:// server address."); return }
        if (phone.filter { it.isDigit() }.length < 10) { say("Enter your 10-digit mobile number."); return }
        say("Calling you…")
        background({ Api.request(this, "POST", "/auth/otp/start", JSONObject().put("phone", phone)) }) { r ->
            if (r.ok) {
                codePhone = r.json.optString("phone", phone)
                say(r.json.optString("message", "We're calling you. Listen for the code."))
                then()
            } else say(r.json.optString("error", "Couldn't call you (${r.code})."))
        }
    }

    private fun verify(phone: String, code: String, name: String) {
        val p = codePhone.ifEmpty { phone }
        background({
            Api.request(this, "POST", "/api/app/login", JSONObject().put("phone", p).put("code", code).put("name", name.trim()))
        }) { r ->
            if (!r.ok) { say(r.json.optString("error", "Sign-in failed (${r.code}).")); return@background }
            Prefs.saveLogin(this, r.json.optString("token"), r.json.optString("name"))
            account = r.json
            codePhone = ""
            say("✅ Signed in.")
            if (notificationsAllowed()) PushService.register(this)
            render()
        }
    }

    // ---------------------------------------------------------------- signed in

    private fun loadAccount() {
        background({ Api.request(this, "GET", "/api/app/me") }) { r ->
            if (r.code == 401) { Prefs.signOut(this); account = null; say("Please sign in again.") }
            else if (r.ok) account = r.json
            if (Prefs.signedIn(this) && notificationsAllowed()) PushService.register(this)
            render()
        }
    }

    private fun renderHome() {
        val a = account
        val name = a?.optString("name").orEmpty().ifEmpty { Prefs.name(this) }
        root.addView(text("Namaste${if (name.isEmpty()) "" else ", $name"} 🙏" +
            (a?.optString("phone")?.takeIf { it.isNotEmpty() }?.let { "\nProtecting $it" } ?: ""), 17f))

        root.addView(Button(this).apply {
            text = "🛡️ Shield my call"
            textSize = 22f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#B3261E"))
            minHeight = dp(84)
            contentDescription = "Shield my call. FraudPakad will call you; answer and tap Merge."
            setOnClickListener { shieldNow() }
        })
        root.addView(text("On a suspicious call? Tap Shield. Answer our call (“Hold & Accept”), then tap Merge. " +
            "We listen quietly, warn you on the call if it's a scam, and alert your family.", 15f))

        // Setup checklist: only what's still missing
        val roleHeld = roleManager.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING) &&
            roleManager.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)
        root.addView(heading("Setup"))
        root.addView(text(listOf(
            if (roleHeld) "✅ Checking unknown callers" else "⬜ Not checking unknown callers yet",
            if (notificationsAllowed()) "✅ Notifications on" else "⬜ Notifications off",
            when {
                !PushService.available(this) -> "⬜ Scam alerts aren't set up in this build"
                a?.optBoolean("push_ready") == false -> "⬜ Scam alerts aren't set up on the server yet"
                else -> "✅ Scam alerts come to this phone"
            },
        ).joinToString("\n"), 16f))
        if (!roleHeld) root.addView(button("Make FraudPakad your caller ID & spam app") {
            @Suppress("DEPRECATION")
            startActivityForResult(roleManager.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING), 1)
        })
        if (!notificationsAllowed()) root.addView(button("Allow notifications") {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
        })
        if (PushService.available(this) && notificationsAllowed()) root.addView(button("Send me a test alert") {
            background({ Api.request(this, "POST", "/api/app/test-alert", JSONObject()) }) { r ->
                say(if (r.json.optBoolean("ok")) "Test alert sent. It should pop up in a moment."
                    else "No alert went out. Check your internet and try again.")
            }
        })

        // Numbers you protect
        root.addView(heading("Numbers you protect"))
        root.addView(text("Add Papa, Mummy or anyone you look after. When they're on a scam call with FraudPakad, " +
            "you get an alert right away. They should install FraudPakad and sign in too.", 15f))
        val watches = a?.optJSONArray("watches")
        if (watches == null || watches.length() == 0) root.addView(text("No one yet.", 15f))
        else for (i in 0 until watches.length()) {
            val w = watches.getJSONObject(i)
            val label = w.optString("label")
            val phone = w.optString("phone")
            root.addView(LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                addView(text("$label · $phone", 16f), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                addView(Button(this@MainActivity).apply {
                    text = "Remove"
                    contentDescription = "Remove $label"
                    setOnClickListener { watchRequest("/api/app/watch/remove", JSONObject().put("phone", phone), "Removed $label.") }
                })
            })
        }
        val label = field("Name", "e.g. Papa", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_WORDS)
        val phone = field("Their mobile number", "98765 43210", InputType.TYPE_CLASS_PHONE)
        root.addView(label.first); root.addView(label.second)
        root.addView(phone.first); root.addView(phone.second)
        root.addView(button("Add") {
            val l = label.second.text.toString().trim().ifEmpty { "Family" }
            watchRequest("/api/app/watch", JSONObject().put("label", l).put("phone", phone.second.text.toString()), "Added $l.")
        })

        // Incoming calls
        root.addView(heading("Unknown callers"))
        root.addView(Switch(this).apply {
            text = "Block numbers confirmed as scams automatically"
            textSize = 16f
            isChecked = Prefs.autoBlock(this@MainActivity)
            setPadding(0, dp(12), 0, dp(12))
            setOnCheckedChangeListener { _, on -> Prefs.setAutoBlock(this@MainActivity, on) }
        })
        val lookupField = field("Check a number", "e.g. 98765 43210", InputType.TYPE_CLASS_PHONE)
        root.addView(lookupField.first); root.addView(lookupField.second)
        root.addView(button("Check") { lookup(lookupField.second.text.toString().trim()) })

        root.addView(heading("Account"))
        root.addView(button("Sign out") {
            background({ Api.request(this, "POST", "/api/app/logout", JSONObject()) }) {
                Prefs.signOut(this); account = null; say("Signed out."); render()
            }
        })
    }

    private fun watchRequest(path: String, body: JSONObject, done: String) {
        background({ Api.request(this, "POST", path, body) }) { r ->
            if (r.ok) { account = r.json; render(); say(done) }
            else say(r.json.optString("error", "Something went wrong (${r.code})."))
        }
    }

    private fun shieldNow() {
        say("🛡️ Asking FraudPakad to call you…")
        background({ Api.request(this, "POST", "/api/app/shield", JSONObject()) }) { r ->
            say(r.json.optString("message", r.json.optString("error", "Something went wrong.")))
        }
    }

    private fun lookup(number: String) {
        if (number.isEmpty()) return
        background({ Api.request(this, "GET", "/api/app/lookup?number=" + Api.enc(number)) }) { r ->
            val j = r.json
            say(when {
                !r.ok -> j.optString("error", "Lookup failed (${r.code}).")
                j.optBoolean("known_scam") ->
                    "⚠️ ${j.optString("number")} is a reported scam number" +
                        j.optString("scam_type").let { if (it.isEmpty()) "." else ": $it." } +
                        "\nCaught by our agent ${j.optInt("agent_confirmed")}×, reported by users ${j.optInt("user_reports")}×."
                else -> "No reports for ${j.optString("number", number)}. Still be careful with anyone asking for money or OTP."
            })
        }
    }

    // ---------------------------------------------------------------- small helpers

    private fun notificationsAllowed() = Build.VERSION.SDK_INT < 33 ||
        checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    private fun say(s: String) { status.text = s }

    private fun <T> background(work: () -> T, done: (T) -> Unit) {
        Thread {
            val out = try { work() } catch (e: Exception) { null }
            runOnUiThread {
                @Suppress("UNCHECKED_CAST")
                if (out == null) say("Couldn't reach FraudPakad. Check your internet and try again.")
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
