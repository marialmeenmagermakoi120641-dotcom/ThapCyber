package com.thapcyber.app
import androidx.compose.ui.graphics.Color

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.content.Context
import org.json.JSONArray
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Divider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import com.thapcyber.app.data.AppDatabase
import com.thapcyber.app.data.ScanHistory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch


data class ScanResult(
    val url: String,
    val risk: String,
    val malicious: Int,
    val suspicious: Int,
    val harmless: Int,
    val undetected: Int,
    val score: Int = 0,
    val safe: Boolean = false,
    val status: String = "completed",
    val analysisId: String = "",
    val reasons: List<String> = emptyList(),
    val indicators: List<String> = emptyList(),
    val recommendation: String = "",
    val hostname: String = "",
    val protocol: String = ""
)


class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            var isLoggedIn by remember { mutableStateOf(false) }
            var loginLoading by remember { mutableStateOf(false) }
            var loginError by remember { mutableStateOf("") }
            var authToken by remember { mutableStateOf("") }

            if (isLoggedIn) {
                ThapCyberApp(authToken = authToken)
            } else {
                AuthScreen(
                    onLogin = { email, password ->
                        if (!loginLoading) {
                            loginLoading = true
                            loginError = ""

                            Thread {
                                var connection: HttpURLConnection? = null

                                try {
                                    connection = URL(
                                        "http://10.0.2.2:5001/login"
                                    ).openConnection() as HttpURLConnection

                                    connection.requestMethod = "POST"
                                    connection.setRequestProperty(
                                        "Content-Type",
                                        "application/json"
                                    )
                                    connection.doOutput = true
                                    connection.connectTimeout = 15000
                                    connection.readTimeout = 15000

                                    val requestBody = JSONObject().apply {
                                        put("email", email)
                                        put("password", password)
                                    }

                                    connection.outputStream.use {
                                        it.write(requestBody.toString().toByteArray())
                                    }

                                    val responseCode = connection.responseCode

                                    val responseText = (
                                            if (responseCode in 200..299) {
                                                connection.inputStream
                                            } else {
                                                connection.errorStream
                                            }
                                            )?.bufferedReader()?.use { it.readText() } ?: ""

                                    val response = JSONObject(responseText)
                                    val token = response.optString("token")

                                    Handler(Looper.getMainLooper()).post {
                                        if (responseCode in 200..299 && token.isNotBlank()) {
                                            authToken = token
                                            isLoggedIn = true
                                            loginError = ""
                                        } else {
                                            loginError = response.optString(
                                                "error",
                                                "Login failed. Please check your details."
                                            )
                                        }

                                        loginLoading = false
                                    }

                                } catch (e: Exception) {
                                    Handler(Looper.getMainLooper()).post {
                                        loginError = "Could not connect to the server."
                                        loginLoading = false
                                    }
                                } finally {
                                    connection?.disconnect()
                                }
                            }.start()
                        }
                    },
                    onRegisterClick = { name, email, password ->
                        if (!loginLoading) {
                            loginLoading = true
                            loginError = ""

                            Thread {
                                var connection: HttpURLConnection? = null

                                try {
                                    connection = URL(
                                        "http://10.0.2.2:5001/register"
                                    ).openConnection() as HttpURLConnection

                                    connection.requestMethod = "POST"
                                    connection.setRequestProperty(
                                        "Content-Type",
                                        "application/json"
                                    )
                                    connection.doOutput = true
                                    connection.connectTimeout = 15000
                                    connection.readTimeout = 15000

                                    val requestBody = JSONObject().apply {
                                        put("name", name.trim())
                                        put("email", email.trim())
                                        put("password", password)
                                    }

                                    connection.outputStream.use {
                                        it.write(requestBody.toString().toByteArray())
                                    }

                                    val responseCode = connection.responseCode

                                    val responseText = (
                                            if (responseCode in 200..299) {
                                                connection.inputStream
                                            } else {
                                                connection.errorStream
                                            }
                                            )?.bufferedReader()?.use { it.readText() } ?: ""

                                    val response = JSONObject(responseText)

                                    Handler(Looper.getMainLooper()).post {
                                        loginError = if (responseCode == 201) {
                                            "Account created successfully. Please log in."
                                        } else {
                                            response.optString(
                                                "error",
                                                "Registration failed. Please try again."
                                            )
                                        }

                                        loginLoading = false
                                    }

                                } catch (e: Exception) {
                                    Handler(Looper.getMainLooper()).post {
                                        loginError = "Could not connect to the server."
                                        loginLoading = false
                                    }
                                } finally {
                                    connection?.disconnect()
                                }
                            }.start()
                        }
                    },
                    isLoading = loginLoading,
                    errorMessage = loginError
                )
            }

        }
        }
    }


@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ThapCyberApp(authToken: String)  {
    val context = LocalContext.current
    val database = remember { AppDatabase.getDatabase(context) }
    val scanHistoryDao = remember { database.scanHistoryDao() }
    var url by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<ScanResult?>(null) }
    var error by remember { mutableStateOf("") }

    var history by remember {
        mutableStateOf<List<ScanResult>>(emptyList())
    }
    LaunchedEffect(scanHistoryDao) {
        scanHistoryDao.getAllScans().collect { savedScans ->
            history = savedScans.map { saved ->
                ScanResult(
                    url = saved.url,
                    risk = saved.risk,
                    malicious = saved.malicious,
                    suspicious = saved.suspicious,
                    harmless = saved.harmless,
                    undetected = saved.undetected
                )
            }
        }
    }


    fun checkUrl() {

        val cleanUrl = url.trim()

        if (cleanUrl.isEmpty()) {
            error = "Please enter a website URL."
            result = null
            return
        }

        val normalizedUrl = when {
            cleanUrl.equals("http://", ignoreCase = true) ||
                    cleanUrl.equals("https://", ignoreCase = true) -> {
                error = "Please enter a valid website address."
                result = null
                return
            }

            cleanUrl.startsWith("http://", ignoreCase = true) -> cleanUrl
            cleanUrl.startsWith("https://", ignoreCase = true) -> cleanUrl
            else -> "https://$cleanUrl"
        }
        val parsedUri = android.net.Uri.parse(normalizedUrl)
        val hostname = parsedUri.host

        val validHost = hostname != null &&
                hostname.isNotBlank() &&
                hostname.contains(".") &&
                !hostname.startsWith(".") &&
                !hostname.endsWith(".")

        if (!validHost) {
            error = "Please enter a valid website address."
            result = null
            return
        }

        loading = true
        error = ""
        result = null

        Thread {

            try {
                val connection = URL(
                    "http://10.0.2.2:5001/check-url"
                ).openConnection() as HttpURLConnection

                connection.requestMethod = "POST"
                connection.setRequestProperty(
                    "Content-Type",
                    "application/json"
                )

                connection.setRequestProperty(
                    "Authorization",
                    "Bearer $authToken"
                )

                connection.doOutput = true
                connection.connectTimeout = 15000
                connection.readTimeout = 180000

                val json = JSONObject()
                json.put("url", normalizedUrl)

                connection.outputStream.use { output ->
                    output.write(json.toString().toByteArray())
                }

                val responseCode = connection.responseCode

                if (responseCode !in 200..299) {
                    throw Exception("Server returned error $responseCode")
                }

                var data = JSONObject(
                    connection.inputStream.bufferedReader().use {
                        it.readText()
                    }
                )

                connection.disconnect()

// Automatically check pending VirusTotal analysis
                var attempts = 0

                while (
                    data.optString("status") == "queued" &&
                    attempts < 8
                ) {
                    val analysisId = data.optString("analysis_id")

                    if (analysisId.isBlank()) break

                    Thread.sleep(15000)

                    val statusConnection = URL(
                        "http://10.0.2.2:5001/check-status"
                    ).openConnection() as HttpURLConnection

                    statusConnection.requestMethod = "POST"
                    statusConnection.setRequestProperty(
                        "Content-Type",
                        "application/json"
                    )
                    statusConnection.doOutput = true
                    statusConnection.connectTimeout = 15000
                    statusConnection.readTimeout = 30000

                    val statusJson = JSONObject().apply {
                        put("url", normalizedUrl)
                        put("analysis_id", analysisId)
                    }

                    statusConnection.outputStream.use { output ->
                        output.write(statusJson.toString().toByteArray())
                    }

                    val statusCode = statusConnection.responseCode

                    if (statusCode !in 200..299) {
                        statusConnection.disconnect()
                        throw Exception("Status check failed: $statusCode")
                    }

                    val statusResponse =
                        statusConnection.inputStream.bufferedReader().use {
                            it.readText()
                        }

                    statusConnection.disconnect()

                    data = JSONObject(statusResponse)
                    attempts++
                }



                val reasons = data.optJSONArray("reasons")?.let { array ->
                    List(array.length()) { index -> array.optString(index) }
                } ?: emptyList()

                val indicators = data.optJSONArray("indicators")?.let { array ->
                    List(array.length()) { index -> array.optString(index) }
                } ?: emptyList()

                val scan = ScanResult(
                    url = data.optString("url", cleanUrl),
                    risk = data.optString("risk", "Unknown"),
                    malicious = data.optInt("malicious", 0),
                    suspicious = data.optInt("suspicious", 0),
                    harmless = data.optInt("harmless", 0),
                    undetected = data.optInt("undetected", 0),
                    score = data.optInt("score", 0),
                    safe = data.optBoolean("safe", false),
                    status = data.optString("status", "completed"),
                    analysisId = data.optString("analysis_id", ""),
                    reasons = reasons,
                    indicators = indicators,
                    recommendation = data.optString("recommendation", ""),
                    hostname = data.optString("hostname", ""),
                    protocol = data.optString("protocol", "")
                )
                kotlinx.coroutines.runBlocking {
                    scanHistoryDao.deleteByUrl(scan.url)

                    scanHistoryDao.insert(
                        ScanHistory(
                            url = scan.url,
                            risk = scan.risk,
                            malicious = scan.malicious,
                            suspicious = scan.suspicious,
                            harmless = scan.harmless,
                            undetected = scan.undetected
                        )
                    )
                }

                Handler(Looper.getMainLooper()).post {

                    result = scan
                    loading = false

                    history = listOf(scan) +
                            history.filter {
                                it.url != scan.url
                            }.take(9)

                }

            } catch (e: Exception) {

                Handler(Looper.getMainLooper()).post {

                    loading = false
                    error = "Connection error: ${e.message ?: "Unknown error"}"
                }
            }

        }.start()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "ThapCyber",
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Cybersecurity URL Scanner",
                            fontSize = 12.sp
                        )
                    }
                }
            )
        }
    ) { padding ->

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {

            item {

                Spacer(modifier = Modifier.height(10.dp))

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    elevation = CardDefaults.cardElevation(
                        defaultElevation = 4.dp
                    )
                ) {

                    Column(
                        modifier = Modifier.padding(20.dp)
                    ) {

                        Text(
                            text = "Stay Safe Online",
                            fontSize = 24.sp,
                            fontWeight = FontWeight.Bold
                        )

                        Spacer(modifier = Modifier.height(6.dp))

                        Text(
                            text = "Check a website before visiting it using real threat intelligence from VirusTotal."
                        )

                        Spacer(modifier = Modifier.height(18.dp))

                        OutlinedTextField(
                            value = url,
                            onValueChange = {
                                url = it
                                error = ""
                            },
                            modifier = Modifier.fillMaxWidth(),
                            label = {
                                Text("Website URL")
                            },
                            placeholder = {
                                Text("https://example.com")
                            },
                            singleLine = true
                        )

                        Spacer(modifier = Modifier.height(12.dp))

                        Button(
                            onClick = { checkUrl() },
                            modifier = Modifier.fillMaxWidth(),
                            enabled = !loading
                        ) {

                            if (loading) {
                                CircularProgressIndicator(
                                    modifier = Modifier
                                        .width(20.dp)
                                        .height(20.dp),
                                    strokeWidth = 2.dp
                                )

                                Spacer(
                                    modifier = Modifier.width(10.dp)
                                )

                                Text("Analyzing...")
                            } else {
                                Text("CHECK URL")
                            }
                        }
                    }
                }
            }

            if (error.isNotEmpty()) {

                item {

                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text(
                            text = error,
                            modifier = Modifier.padding(16.dp),
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            }

            result?.let { scan ->

                item {

                    Text(
                        text = "Security Analysis",
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold
                    )

                    Spacer(modifier = Modifier.height(8.dp))

                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(18.dp)
                    ) {

                        Column(
                            modifier = Modifier.padding(20.dp)
                        ) {

                            Text(
                                text = scan.risk,
                                fontSize = 28.sp,
                                fontWeight = FontWeight.Bold
                            )

                            Spacer(modifier = Modifier.height(6.dp))

                            Text(
                                text = if (
                                    scan.risk.equals("Analysis Pending", ignoreCase = true)
                                ) {
                                    "VirusTotal is still processing this URL. Please wait."
                                } else {
                                    "VirusTotal analysis completed"
                                },
                                fontWeight = FontWeight.Medium
                            )

                            Spacer(modifier = Modifier.height(12.dp))

                            Text(
                                text = scan.url,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )

                            Spacer(modifier = Modifier.height(18.dp))

                            Divider()

                            Spacer(modifier = Modifier.height(14.dp))


                            Column {

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text("Malicious")
                                    Text(
                                        text = scan.malicious.toString(),
                                        fontWeight = FontWeight.Bold
                                    )
                                }

                                Spacer(modifier = Modifier.height(10.dp))

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text("Suspicious")
                                    Text(
                                        text = scan.suspicious.toString(),
                                        fontWeight = FontWeight.Bold
                                    )
                                }

                                Spacer(modifier = Modifier.height(10.dp))

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text("Harmless")
                                    Text(
                                        text = scan.harmless.toString(),
                                        fontWeight = FontWeight.Bold
                                    )
                                }

                                Spacer(modifier = Modifier.height(10.dp))

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text("Undetected")
                                    Text(
                                        text = scan.undetected.toString(),
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }


                            Spacer(modifier = Modifier.height(18.dp))


                            Spacer(modifier = Modifier.height(18.dp))

                            Divider()

                            Spacer(modifier = Modifier.height(14.dp))

                            Text(
                                text = "Why This Risk Score?",
                                fontSize = 18.sp,
                                fontWeight = FontWeight.Bold
                            )

                            Spacer(modifier = Modifier.height(10.dp))

// Display actual reasons returned by the Flask backend
                            if (scan.reasons.isNotEmpty()) {

                                scan.reasons.forEach { reason ->
                                    Text(
                                        text = "• $reason",
                                        color = Color.Gray,
                                        fontSize = 14.sp,
                                        modifier = Modifier.padding(vertical = 3.dp)
                                    )
                                }

                            } else {

                                Text(
                                    text = "No additional explanation was returned for this scan.",
                                    color = Color.Gray,
                                    fontSize = 14.sp
                                )
                            }

                            Spacer(modifier = Modifier.height(12.dp))

// Recommendation section
                            Text(
                                text = "Recommendation",
                                fontWeight = FontWeight.Bold,
                                fontSize = 15.sp
                            )

                            Spacer(modifier = Modifier.height(5.dp))

                            Text(
                                text = scan.recommendation.ifBlank {
                                    "No recommendation is currently available."
                                },
                                fontSize = 14.sp,
                                color = Color.Gray
                            )




                            Spacer(modifier = Modifier.height(4.dp))

                            Text(
                                text = "Recent Scans",
                                fontSize = 20.sp,
                                fontWeight = FontWeight.Bold
                            )


                            history.forEach { scan ->

                                Card(
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(14.dp)
                                ) {

                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(16.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {

                                        Column(
                                            modifier = Modifier.weight(1f)
                                        ) {

                                            Text(
                                                text = scan.url,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                                fontWeight = FontWeight.Medium
                                            )

                                            Spacer(
                                                modifier = Modifier.height(4.dp)
                                            )

                                            Text(
                                                text = scan.risk,
                                                fontSize = 13.sp
                                            )
                                        }

                                        Spacer(
                                            modifier = Modifier.width(10.dp)
                                        )

                                        Text(
                                            text = "${scan.malicious} threats",
                                            fontSize = 12.sp
                                        )
                                    }
                                }
                            }
                        }



                        Spacer(modifier = Modifier.height(10.dp))

                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(18.dp)
                        ) {

                            Column(
                                modifier = Modifier.padding(18.dp)
                            ) {

                                Text(
                                    text = "About ThapCyber",
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 18.sp
                                )

                                Spacer(modifier = Modifier.height(8.dp))

                                Text(
                                    text = "ThapCyber is a cybersecurity application designed to help users identify potentially malicious or suspicious website URLs before visiting them."
                                )

                                Spacer(modifier = Modifier.height(8.dp))

                                Text(
                                    text = "Powered by real-time VirusTotal threat intelligence."
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(24.dp))
                    }
                }
            }
        }

        @Composable
        fun ScanStat(
            title: String,
            value: Int
        ) {


            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 5.dp),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {

                Text(text = title)

                Text(
                    text = value.toString(),
                    fontWeight = FontWeight.Bold
                )
            }
        }
    }
}

