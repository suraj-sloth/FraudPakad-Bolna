package ai.fraudpakad.callerid

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import org.json.JSONObject

object Notify {
    private const val CHANNEL = "incoming_calls"

    private fun manager(c: Context): NotificationManager {
        val nm = c.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "Incoming call checks", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Unknown and reported-scam callers, with a Shield button"
            }
        )
        return nm
    }

    private fun idFor(number: String) = number.hashCode()

    private fun action(c: Context, act: String, number: String, label: String): Notification.Action {
        val intent = Intent(c, ShieldReceiver::class.java).setAction(act).putExtra(ShieldReceiver.EXTRA_NUMBER, number)
        val pi = PendingIntent.getBroadcast(
            c, (act + number).hashCode(), intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return Notification.Action.Builder(null, label, pi).build()
    }

    /** Shown for every screened (non-contact) incoming call. */
    fun incoming(c: Context, number: String, info: JSONObject?, blocked: Boolean) {
        val shown = number.ifEmpty { "Hidden number" }
        val knownScam = info?.optBoolean("known_scam") == true
        val scamType = info?.optString("scam_type").orEmpty()
        val title = when {
            blocked -> "🚫 Blocked a reported scam number"
            knownScam -> "⚠️ Reported SCAM number is calling"
            else -> "Unknown caller"
        }
        val text = when {
            knownScam -> "$shown · ${scamType.ifEmpty { "reported by FraudPakad users" }}. Don't share OTP or send money."
            !Prefs.paired(c) -> "$shown · Not in your contacts. Open FraudPakad and sign in to use Shield."
            else -> "$shown · Not in your contacts. Sounds like a scam? Tap Shield, answer our call, then tap Merge."
        }
        val b = Notification.Builder(c, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setCategory(Notification.CATEGORY_CALL)
            .setTimeoutAfter(30 * 60 * 1000L)
        if (Prefs.paired(c) && number.isNotEmpty()) {
            if (!blocked) b.addAction(action(c, ShieldReceiver.ACTION_SHIELD, number, "🛡️ Shield this call"))
            if (!knownScam) b.addAction(action(c, ShieldReceiver.ACTION_REPORT, number, "Report scam"))
        }
        manager(c).notify(idFor(number), b.build())
    }

    private const val ALERTS = "scam_alerts"

    /** A scam alert or info from FraudPakad (Firebase push). Alerts use a loud channel and stay until opened. */
    fun alert(c: Context, title: String, body: String, urgent: Boolean) {
        val nm = manager(c)
        nm.createNotificationChannel(
            NotificationChannel(ALERTS, "Scam alerts", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "When you or someone you protect is on a scam call"
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 400, 150, 400, 150, 400)
            }
        )
        val open = PendingIntent.getActivity(
            c, 0, Intent(c, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        val b = Notification.Builder(c, ALERTS)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(Notification.BigTextStyle().bigText(body))
            .setContentIntent(open)
            .setAutoCancel(true)
            .setCategory(if (urgent) Notification.CATEGORY_ALARM else Notification.CATEGORY_MESSAGE)
        if (urgent) b.setColor(0xFFB3261E.toInt()).setColorized(false)
        nm.notify((System.currentTimeMillis() % Int.MAX_VALUE).toInt(), b.build())
    }

    /** Replaces the incoming-call notification with the outcome of Shield / Report. */
    fun status(c: Context, number: String, title: String, text: String) {
        val b = Notification.Builder(c, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setTimeoutAfter(10 * 60 * 1000L)
        manager(c).notify(idFor(number), b.build())
    }
}
