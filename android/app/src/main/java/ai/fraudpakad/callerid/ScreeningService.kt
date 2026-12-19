package ai.fraudpakad.callerid

import android.telecom.Call
import android.telecom.CallScreeningService
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * Android binds this for incoming calls once the user makes FraudPakad their caller ID & spam app
 * (the same role Truecaller uses). On Android 10+ it is only bound for numbers NOT in the user's contacts.
 *
 * It sees the number, never the audio. It asks the FraudPakad server whether the number is a known scam,
 * optionally blocks it, and posts a notification with "🛡️ Shield" (merge the Bolna agent in) and "Report".
 * Android gives us about 5 seconds to answer, so the lookup has a short timeout and fails open.
 */
class ScreeningService : CallScreeningService() {
    private val pool = Executors.newSingleThreadExecutor()

    override fun onScreenCall(details: Call.Details) {
        if (details.callDirection != Call.Details.DIRECTION_INCOMING) {
            respondToCall(details, CallResponse.Builder().build())
            return
        }
        val number = details.handle?.schemeSpecificPart.orEmpty()
        pool.execute {
            val info: JSONObject? = if (number.isNotEmpty() && Prefs.paired(this)) {
                try {
                    val r = Api.request(this, "GET", "/api/app/lookup?number=" + Api.enc(number), timeoutMs = 2000)
                    if (r.ok) r.json else null
                } catch (e: Exception) {
                    null // offline or slow: never hold up the call
                }
            } else null

            val knownScam = info?.optBoolean("known_scam") == true
            val block = knownScam && Prefs.autoBlock(this)
            val response = CallResponse.Builder()
                .setDisallowCall(block)
                .setRejectCall(block)
                .setSkipNotification(block)
                .setSkipCallLog(false)
                .build()
            respondToCall(details, response)
            Notify.incoming(this, number, info, blocked = block)
        }
    }

    override fun onDestroy() {
        pool.shutdown()
        super.onDestroy()
    }
}
