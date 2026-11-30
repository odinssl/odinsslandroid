package com.odin.speedtester

import android.os.Bundle
import android.util.Base64
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import kotlinx.coroutines.*
import libv2ray.Libv2ray
import libv2ray.V2RayPoint
import libv2ray.V2RayVPNServiceSupportsSet
import okhttp3.*
import okhttp3.MediaType.Companion.toMediaType
import okio.BufferedSink
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import java.net.URLDecoder
import java.util.concurrent.TimeUnit

class MainActivity : AppCompatActivity() {

    private lateinit var etConfigs: EditText
    private lateinit var btnStart: Button
    private lateinit var btnStop: Button
    private lateinit var tvStatus: TextView
    private lateinit var tvResults: TextView

    private var testJob: Job? = null

    data class NodeConfig(
        val raw: String,
        val protocol: String,
        val name: String,
        val address: String,
        val port: Int,
        val uuid: String,
        val encryption: String = "none",
        val flow: String = "",
        val security: String = "none",
        val sni: String = "",
        val alpn: List<String> = emptyList(),
        val netType: String = "tcp",
        val headerType: String = "none",
        val host: String = "",
        val path: String = "/",
        val serviceName: String = "",
        val fp: String = "chrome",
        val pbk: String = "",
        val sid: String = "",
        val spx: String = "/",
        val alterId: Int = 0
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        etConfigs = findViewById(R.id.etConfigs)
        btnStart = findViewById(R.id.btnStart)
        btnStop = findViewById(R.id.btnStop)
        tvStatus = findViewById(R.id.tvStatus)
        tvResults = findViewById(R.id.tvResults)

        Libv2ray.initV2Env(filesDir.absolutePath, "")

        btnStart.setOnClickListener {
            val input = etConfigs.text.toString().trim()
            if (input.isEmpty()) {
                tvStatus.text = "Please paste a subscription link or config first."
                return@setOnClickListener
            }
            startTesting(input)
        }

        btnStop.setOnClickListener {
            testJob?.cancel()
            tvStatus.text = "Stopped by user."
            btnStart.isEnabled = true
            btnStop.isEnabled = false
        }
    }

    private fun startTesting(rawInput: String) {
        btnStart.isEnabled = false
        btnStop.isEnabled = true
        tvResults.text = ""

        testJob = CoroutineScope(Dispatchers.IO).launch {
            try {
                val lines = resolveInputLines(rawInput)
                val nodes = lines.mapNotNull { parseConfigLine(it) }

                if (nodes.isEmpty()) {
                    withContext(Dispatchers.Main) {
                        tvStatus.text = "No valid VLESS/VMess/Trojan configs found."
                        btnStart.isEnabled = true
                        btnStop.isEnabled = false
                    }
                    return@launch
                }

                for ((index, node) in nodes.withIndex()) {
                    if (!isActive) break

                    withContext(Dispatchers.Main) {
                        tvStatus.text = "Testing [${index + 1}/${nodes.size}]: ${node.name}..."
                    }

                    val localPort = 20900 + (index % 50)
                    val resultLine = runSingleNodeTest(node, localPort)

                    withContext(Dispatchers.Main) {
                        tvResults.append("[${index + 1}/${nodes.size}] ${node.name} -> $resultLine\n\n")
                    }
                }

                withContext(Dispatchers.Main) {
                    tvStatus.text = "Finished testing ${nodes.size} config(s)."
                    btnStart.isEnabled = true
                    btnStop.isEnabled = false
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    tvStatus.text = "Error: ${e.message}"
                    btnStart.isEnabled = true
                    btnStop.isEnabled = false
                }
            }
        }
    }

    private fun resolveInputLines(input: String): List<String> {
        val trimmed = input.trim()
        if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
            withContextMainStatus("Fetching subscription link...")
            val client = OkHttpClient.Builder()
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(15, TimeUnit.SECONDS)
                .build()
            val req = Request.Builder().url(trimmed).build()
            val body = client.newCall(req).execute().body?.string() ?: ""
            val decoded = try {
                String(Base64.decode(body.trim(), Base64.DEFAULT), Charsets.UTF_8)
            } catch (e: Exception) {
                body
            }
            return decoded.lines().map { it.trim() }.filter { it.isNotEmpty() }
        }
        return trimmed.lines().map { it.trim() }.filter { it.isNotEmpty() }
    }

    private fun withContextMainStatus(msg: String) {
        runOnUiThread { tvStatus.text = msg }
    }

    private fun runSingleNodeTest(node: NodeConfig, socksPort: Int): String {
        val xrayJson = buildXrayJson(node, socksPort)
        val point: V2RayPoint = Libv2ray.newV2RayPoint(object : V2RayVPNServiceSupportsSet {
            override fun shutdown(): Long = 0
            override fun prepare(): Long = 0
            override fun protect(l: Long): Boolean = true
            override fun onEmitStatus(l: Long, s: String?): Long = 0
            override fun setup(s: String): Long = 0
        }, false)

        return try {
            point.configureFileContent = xrayJson
            point.domainName = "${node.address}:${node.port}"
            point.runLoop(false)
            Thread.sleep(1500)

            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))
            val client = OkHttpClient.Builder()
                .proxy(proxy)
                .connectTimeout(6, TimeUnit.SECONDS)
                .readTimeout(4, TimeUnit.SECONDS)
                .writeTimeout(6, TimeUnit.SECONDS)
                .build()

            // 1. Download Test (3 MB real stream)
            val dlBytesTarget = 3L * 1024L * 1024L
            val dlReq = Request.Builder()
                .url("https://speed.cloudflare.com/__down?bytes=$dlBytesTarget")
                .build()

            var downloaded = 0L
            val t0 = System.nanoTime()
            client.newCall(dlReq).execute().use { resp ->
                if (!resp.isSuccessful) return "FAILED (DL HTTP ${resp.code})"
                val stream = resp.body?.byteStream() ?: return "FAILED (Empty Stream)"
                val buf = ByteArray(32768)
                while (true) {
                    val read = stream.read(buf)
                    if (read == -1) break
                    downloaded += read
                }
            }
            val dlSec = (System.nanoTime() - t0) / 1_000_000_000.0
            if (downloaded < dlBytesTarget * 0.85 || dlSec <= 0.0) {
                return "FAILED (DL Stalled at ${downloaded / 1024}KB)"
            }
            val dlMbps = (downloaded * 8.0) / (dlSec * 1_000_000.0)

            // 2. Upload Test (1.5 MB chunked stream)
            val ulBytesTarget = 1536 * 1024
            val ulBody = object : RequestBody() {
                override fun contentType() = "application/octet-stream".toMediaType()
                override fun contentLength() = ulBytesTarget.toLong()
                override fun writeTo(sink: BufferedSink) {
                    val chunk = ByteArray(32768) { '0'.code.toByte() }
                    var sent = 0
                    while (sent < ulBytesTarget) {
                        val toWrite = minOf(chunk.size, ulBytesTarget - sent)
                        sink.write(chunk, 0, toWrite)
                        sink.flush()
                        sent += toWrite
                    }
                }
            }

            val ulReq = Request.Builder()
                .url("https://speed.cloudflare.com/__up")
                .post(ulBody)
                .build()

            val t1 = System.nanoTime()
            val ulMbps = try {
                client.newCall(ulReq).execute().use { resp ->
                    val ulSec = (System.nanoTime() - t1) / 1_000_000_000.0
                    if (!resp.isSuccessful || ulSec <= 0.0) {
                        0.0
                    } else {
                        (ulBytesTarget * 8.0) / (ulSec * 1_000_000.0)
                    }
                }
            } catch (e: Exception) {
                return String.format("DL: %.2f Mbps | UL: 0.00 Mbps (Stalled)", dlMbps)
            }

            String.format("DL: %.2f Mbps | UL: %.2f Mbps", dlMbps, ulMbps)
        } catch (e: Exception) {
            "FAILED (${e.javaClass.simpleName})"
        } finally {
            try {
                if (point.isRunning) point.stopLoop()
            } catch (_: Exception) {
            }
        }
    }

    private fun parseConfigLine(line: String): NodeConfig? {
        return try {
            when {
                line.startsWith("vmess://") -> parseVmess(line)
                line.startsWith("vless://") || line.startsWith("trojan://") -> parseVlessOrTrojan(line)
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseVmess(line: String): NodeConfig? {
        val b64 = line.removePrefix("vmess://").trim()
        val jsonStr = String(Base64.decode(b64, Base64.DEFAULT), Charsets.UTF_8)
        val obj = JSONObject(jsonStr)
        val addr = obj.optString("add")
        if (addr.isEmpty()) return null
        val alpnStr = obj.optString("alpn", "")
        return NodeConfig(
            raw = line,
            protocol = "vmess",
            name = obj.optString("ps").ifEmpty { addr },
            address = addr,
            port = obj.optInt("port", 443),
            uuid = obj.optString("id"),
            encryption = obj.optString("scy", "auto"),
            security = obj.optString("tls", "none").ifEmpty { "none" },
            sni = obj.optString("sni").ifEmpty { obj.optString("host") },
            alpn = if (alpnStr.isNotEmpty()) alpnStr.split(",") else emptyList(),
            netType = obj.optString("net", "tcp"),
            headerType = obj.optString("type", "none"),
            host = obj.optString("host"),
            path = obj.optString("path", "/"),
            fp = obj.optString("fp", "chrome"),
            alterId = obj.optInt("aid", 0)
        )
    }

    private fun parseVlessOrTrojan(line: String): NodeConfig? {
        val uri = URI(line)
        val proto = uri.scheme.lowercase()
        val userInfo = uri.userInfo ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port != -1) uri.port else 443

        val params = mutableMapOf<String, String>()
        uri.rawQuery?.split("&")?.forEach { pair ->
            val parts = pair.split("=", limit = 2)
            if (parts.size == 2) {
                params[parts[0]] = URLDecoder.decode(parts[1], "UTF-8")
            }
        }

        val alpnRaw = params["alpn"] ?: ""
        val frag = uri.fragment?.let { URLDecoder.decode(it, "UTF-8") } ?: host

        return NodeConfig(
            raw = line,
            protocol = proto,
            name = frag,
            address = host,
            port = port,
            uuid = URLDecoder.decode(userInfo, "UTF-8"),
            encryption = params["encryption"] ?: "none",
            flow = params["flow"] ?: "",
            security = params["security"] ?: "none",
            sni = params["sni"] ?: "",
            alpn = if (alpnRaw.isNotEmpty()) alpnRaw.split(",") else emptyList(),
            netType = params["type"] ?: "tcp",
            headerType = params["headerType"] ?: "none",
            host = params["host"] ?: "",
            path = params["path"] ?: "/",
            serviceName = params["serviceName"] ?: "",
            fp = params["fp"] ?: "chrome",
            pbk = params["pbk"] ?: "",
            sid = params["sid"] ?: "",
            spx = params["spx"] ?: "/"
        )
    }

    private fun buildXrayJson(node: NodeConfig, socksPort: Int): String {
        val root = JSONObject()
        root.put("log", JSONObject().put("loglevel", "none"))
        root.put("dns", JSONObject().put("servers", JSONArray(listOf("1.1.1.1", "8.8.8.8"))))

        val inbound = JSONObject()
            .put("port", socksPort)
            .put("listen", "127.0.0.1")
            .put("protocol", "socks")
            .put("settings", JSONObject().put("udp", true))
        root.put("inbounds", JSONArray().put(inbound))

        val outbound = JSONObject().put("protocol", node.protocol)
        when (node.protocol) {
            "vless" -> {
                val user = JSONObject()
                    .put("id", node.uuid)
                    .put("encryption", node.encryption)
                if (node.flow.isNotEmpty()) user.put("flow", node.flow)
                val vnext = JSONObject()
                    .put("address", node.address)
                    .put("port", node.port)
                    .put("users", JSONArray().put(user))
                outbound.put("settings", JSONObject().put("vnext", JSONArray().put(vnext)))
            }
            "vmess" -> {
                val user = JSONObject()
                    .put("id", node.uuid)
                    .put("alterId", node.alterId)
                    .put("security", node.encryption)
                val vnext = JSONObject()
                    .put("address", node.address)
                    .put("port", node.port)
                    .put("users", JSONArray().put(user))
                outbound.put("settings", JSONObject().put("vnext", JSONArray().put(vnext)))
            }
            "trojan" -> {
                val server = JSONObject()
                    .put("address", node.address)
                    .put("port", node.port)
                    .put("password", node.uuid)
                outbound.put("settings", JSONObject().put("servers", JSONArray().put(server)))
            }
        }

        val stream = JSONObject()
            .put("network", node.netType)
            .put("security", if (node.security in listOf("tls", "reality")) node.security else "none")

        if (node.security == "tls") {
            val tls = JSONObject()
                .put("serverName", node.sni.ifEmpty { node.host.ifEmpty { node.address } })
                .put("fingerprint", node.fp)
                .put("allowInsecure", false)
            if (node.alpn.isNotEmpty()) tls.put("alpn", JSONArray(node.alpn))
            stream.put("tlsSettings", tls)
        } else if (node.security == "reality") {
            val reality = JSONObject()
                .put("serverName", node.sni)
                .put("fingerprint", node.fp)
                .put("publicKey", node.pbk)
                .put("shortId", node.sid)
                .put("spiderX", node.spx)
            stream.put("realitySettings", reality)
        }

        when (node.netType) {
            "ws" -> {
                val ws = JSONObject().put("path", node.path)
                if (node.host.isNotEmpty()) {
                    ws.put("headers", JSONObject().put("Host", node.host))
                }
                stream.put("wsSettings", ws)
            }
            "xhttp" -> {
                val xhttp = JSONObject()
                    .put("path", node.path)
                    .put("host", node.host.ifEmpty { node.sni })
                stream.put("xhttpSettings", xhttp)
            }
            "grpc" -> {
                val svc = node.serviceName.ifEmpty { node.path.trimStart('/') }
                stream.put("grpcSettings", JSONObject().put("serviceName", svc))
            }
        }

        outbound.put("streamSettings", stream)
        root.put("outbounds", JSONArray().put(outbound))
        return root.toString()
    }
}
