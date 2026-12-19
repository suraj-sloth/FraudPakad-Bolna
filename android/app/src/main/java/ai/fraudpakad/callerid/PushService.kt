package ai.fraudpakad.callerid

import android.content.Context
import com.google.firebase.FirebaseApp
import com.google.firebase.messaging.FirebaseMessaging
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import org.json.JSONObject

/**
 * Scam alerts arrive as Firebase data messages {title, body, kind}. We build the notification ourselves,
 * so alerts always use the loud "Scam alerts" channel, even when the app is closed.
 */
class PushService : FirebaseMessagingService() {
    override fun onMessageReceived(message: RemoteMessage) {
        val d = message.data
        Notify.alert(this, d["title"].orEmpty().ifEmpty { "FraudPakad" }, d["body"].orEmpty(), d["kind"] == "alert")
    }

    override fun onNewToken(token: String) {
        if (Prefs.signedIn(this)) Thread { upload(this, token) }.start()
    }

    companion object {
        fun available(c: Context) = BuildConfig.PUSH_CONFIGURED && FirebaseApp.getApps(c).isNotEmpty()

        private fun upload(c: Context, token: String): Boolean = try {
            Api.request(c, "POST", "/api/app/push-token", JSONObject().put("token", token)).ok
        } catch (e: Exception) {
            false
        }

        /** Tell the server where to send this phone's alerts. Calls back on a background thread. */
        fun register(c: Context, done: (Boolean) -> Unit = {}) {
            if (!available(c)) { done(false); return }
            FirebaseMessaging.getInstance().token.addOnCompleteListener { task ->
                if (!task.isSuccessful) { done(false); return@addOnCompleteListener }
                val token = task.result
                Thread { done(upload(c, token)) }.start()
            }
        }
    }
}
