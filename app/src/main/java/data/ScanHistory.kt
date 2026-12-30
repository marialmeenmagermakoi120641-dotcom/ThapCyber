package com.thapcyber.app.data

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "scan_history")
data class ScanHistory(
    @PrimaryKey(autoGenerate = true)
    val id: Int = 0,

    val url: String,
    val risk: String,
    val malicious: Int,
    val suspicious: Int,
    val harmless: Int,
    val undetected: Int,
    val scannedAt: Long = System.currentTimeMillis()
)