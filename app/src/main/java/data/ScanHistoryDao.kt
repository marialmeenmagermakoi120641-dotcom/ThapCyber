package com.thapcyber.app.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanHistoryDao {

    @Insert
    suspend fun insert(scan: ScanHistory)
    @Query("DELETE FROM scan_history WHERE url = :url")
    suspend fun deleteByUrl(url: String)

    @Query("SELECT * FROM scan_history ORDER BY scannedAt DESC")
    fun getAllScans(): Flow<List<ScanHistory>>

    @Query("DELETE FROM scan_history")
    suspend fun deleteAllScans()
}