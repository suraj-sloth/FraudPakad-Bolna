package ai.fraudpakad.callerid

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import org.json.JSONObject

/** Handles the notification buttons: "🛡️ Shield this call" and "Report scam". */
class ShieldReceiver : BroadcastReceiver() {
    companion object {
        const val ACTION_SHIELD = "ai.fraudpakad.callerid.SHIELD"
        const val ACTION_REPORT = "ai.fraudpakad.callerid.REPORT"
        const val EXTRA_NUMBER = "number"
    }

    override fun onReceive(c: Context, intent: Intent) {
        val number = intent.getStringExtra(EXTRA_NUMBER).orEmpty()
        val act = intent.action
        val pending = goAsync()
        Thread {
            try {
                if (act == ACTION_SHIELD) shield(c, number) else if (act == ACTION_REPORT) report(c, number)
            } catch (e: Exception) {
                Notify.status(c, number, "Couldn't reach FraudPakad", "Check your internet, or add us yourself: Add call → FraudPakad → Merge.")
            } finally {
                pending.finish()
            }
        }.start()
    }

    private fun shield(c: Context, number: String) {
        Notify.status(c, number, "🛡️ Shielding…", "Asking FraudPakad to call you.")
        val r = Api.request(c, "POST", "/api/app/shield", JSONObject().put("caller_number", number))
        val msg = r.json.optString("message", r.json.optString("error", "Something went wrong."))
        if (r.ok) Notify.status(c, number, "📞 FraudPakad is calling you", msg)
        else Notify.status(c, number, "Couldn't start the shield", msg)
    }

    private fun report(c: Context, number: String) {
        val r = Api.request(c, "POST", "/api/app/report", JSONObject().put("number", number))
        if (r.ok) Notify.status(c, number, "Reported $number", "Thanks. When another user reports it too, or our agent catches it on a call, every FraudPakad phone flags it.")
        else Notify.status(c, number, "Couldn't report", r.json.optString("error", "Try again."))
    }
}
