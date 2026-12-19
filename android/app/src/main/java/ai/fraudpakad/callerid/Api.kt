package ai.fraudpakad.callerid

import android.content.Context
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/** Settings kept on the phone: the FraudPakad server, this device's token, and the auto-block switch. */
object Prefs {
    private fun p(c: Context) = c.getSharedPreferences("fraudpakad", Context.MODE_PRIVATE)

    fun server(c: Context): String = p(c).getString("server", "") ?: ""
    fun token(c: Context): String = p(c).getString("token", "") ?: ""
    fun name(c: Context): String = p(c).getString("name", "") ?: ""
    fun paired(c: Context): Boolean = server(c).isNotEmpty() && token(c).isNotEmpty()
    fun autoBlock(c: Context): Boolean = p(c).getBoolean("auto_block", false)

    fun savePairing(c: Context, server: String, token: String, name: String) =
        p(c).edit().putString("server", server).putString("token", token).putString("name", name).apply()

    fun setAutoBlock(c: Context, on: Boolean) = p(c).edit().putBoolean("auto_block", on).apply()
}

/** Tiny JSON-over-HTTPS client for the FraudPakad app API (no third-party libraries). Call off the main thread. */
object Api {
    class Result(val code: Int, val json: JSONObject) {
        val ok get() = code in 200..299
    }

    fun enc(s: String): String = URLEncoder.encode(s, "UTF-8")

    fun request(
        c: Context,
        method: String,
        path: String,
        body: JSONObject? = null,
        timeoutMs: Int = 8000,
        server: String = Prefs.server(c),
    ): Result {
        val conn = URL(server.trimEnd('/') + path).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = method
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            val token = Prefs.token(c)
            if (token.isNotEmpty()) conn.setRequestProperty("Authorization", "Bearer $token")
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(body.toString().toByteArray()) }
            }
            val code = conn.responseCode
            val stream = if (code < 400) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader()?.use { it.readText() } ?: "{}"
            val json = try { JSONObject(text) } catch (e: Exception) { JSONObject() }
            return Result(code, json)
        } finally {
            conn.disconnect()
        }
    }
}
