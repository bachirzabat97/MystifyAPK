package app.mystify.android

import android.Manifest
import android.annotation.SuppressLint
import android.app.*
import android.content.*
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.util.Base64
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import java.nio.ByteBuffer
import java.security.*
import java.security.spec.X509EncodedKeySpec

private const val DAY = 86_400_000L

object License {
    private fun prefs(c: Context) = c.getSharedPreferences("license", Context.MODE_PRIVATE)

    @SuppressLint("HardwareIds")
    fun deviceId(c: Context): String {
        val raw = Settings.Secure.getString(c.contentResolver, Settings.Secure.ANDROID_ID)
        return MessageDigest.getInstance("SHA-256").digest("mystify:$raw".toByteArray())
            .take(8).joinToString("") { "%02X".format(it) }.chunked(4).joinToString("-")
    }

    /** Never goes backwards, so turning the clock back does not add time. */
    fun now(c: Context): Long {
        val t = maxOf(System.currentTimeMillis(), prefs(c).getLong("seen", 0))
        prefs(c).edit().putLong("seen", t).apply()
        return t
    }

    /** Expiry in milliseconds, or null when the code is not for this phone. */
    private fun read(c: Context, code: String): Long? = runCatching {
        val bytes = Base64.decode(code, Base64.URL_SAFE)
        require(bytes.size == 68)
        val spki = hex("3059301306072a8648ce3d020106082a8648ce3d03010703420004") +
            Base64.decode(LICENSE_PUBLIC_KEY, Base64.DEFAULT)
        val ok = Signature.getInstance("SHA256withECDSA").run {
            initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)))
            update(deviceId(c).toByteArray() + bytes.copyOfRange(0, 4))
            verify(der(bytes.copyOfRange(4, 36), bytes.copyOfRange(36, 68)))
        }
        require(ok)
        (ByteBuffer.wrap(bytes, 0, 4).int.toLong() and 0xffffffffL) * 1000
    }.getOrNull()

    private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun der(r: ByteArray, s: ByteArray): ByteArray {
        fun int(v: ByteArray): ByteArray {
            val b = java.math.BigInteger(1, v).toByteArray()
            return byteArrayOf(2, b.size.toByte()) + b
        }
        val body = int(r) + int(s)
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    fun expiry(c: Context): Long? = prefs(c).getString("code", null)?.let { read(c, it) }

    fun activate(c: Context, input: String): Boolean {
        val code = input.filterNot { it.isWhitespace() }
        val end = read(c, code) ?: return false
        if (end <= now(c)) return false
        prefs(c).edit().putString("code", code).apply()
        remind(c, end)
        return true
    }

    fun remind(c: Context, end: Long) {
        val alarms = c.getSystemService(AlarmManager::class.java)
        for (d in 1..3) {
            val at = end - d * DAY
            val intent = PendingIntent.getBroadcast(c, d, Intent(c, LicenseReminder::class.java), PendingIntent.FLAG_IMMUTABLE)
            if (at > System.currentTimeMillis()) alarms.set(AlarmManager.RTC_WAKEUP, at, intent) else alarms.cancel(intent)
        }
    }
}

class LicenseReminder : BroadcastReceiver() {
    @SuppressLint("MissingPermission")
    override fun onReceive(c: Context, intent: Intent) {
        if (Build.VERSION.SDK_INT >= 33 && c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val end = License.expiry(c) ?: return
        val days = (end - License.now(c) + DAY - 1) / DAY
        if (days !in 1..3) return
        val manager = c.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel("license", "License", NotificationManager.IMPORTANCE_HIGH))
        manager.notify(39, Notification.Builder(c, "license").setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle("Mystify license").setContentText("Your license ends in $days day(s).").build())
    }
}

@Composable
fun LicenseGate(context: Context, app: @Composable () -> Unit) {
    var end by remember { mutableStateOf(License.expiry(context)) }
    var now by remember { mutableLongStateOf(License.now(context)) }
    var code by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    LaunchedEffect(Unit) {
        end?.let { License.remind(context, it) }
        while (true) { now = License.now(context); kotlinx.coroutines.delay(10_000) }
    }
    val left = (end ?: 0) - now
    if (left > 0) {
        Box(Modifier.fillMaxSize()) {
            app()
            if (left <= 3 * DAY) Text(
                "License ends in ${(left + DAY - 1) / DAY} day(s)", color = Color.Black,
                modifier = Modifier.align(Alignment.TopCenter).statusBarsPadding().background(Color.Yellow).padding(8.dp),
            )
        }
    } else MaterialTheme(colorScheme = darkColorScheme()) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.safeDrawingPadding().padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically)) {
                Text(if (end == null) "Activate Mystify" else "Your license has ended", style = MaterialTheme.typography.headlineSmall)
                Text("Send this phone ID to get a code:")
                SelectionContainer { Text(License.deviceId(context), style = MaterialTheme.typography.titleLarge) }
                OutlinedTextField(code, { code = it }, label = { Text("License code") }, modifier = Modifier.fillMaxWidth())
                Button(onClick = {
                    if (License.activate(context, code)) { end = License.expiry(context); now = License.now(context) }
                    else error = "This code is not valid for this phone, or it has ended."
                }) { Text("Activate") }
                Text(error)
            }
        }
    }
}
