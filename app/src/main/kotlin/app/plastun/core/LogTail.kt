package app.plastun.core

import java.io.File
import java.io.RandomAccessFile

/** Reading and trimming logs by their end (logs can grow to megabytes). */
object LogTail {
    /**
     * Keeps only the last [keepBytes] (from a line start) once the file is
     * larger than [maxBytes]. Done in place, so writers that append (tor,
     * sing-box, lyrebird open their logs with O_APPEND) keep writing to the
     * same file; a line appended during the trim may be lost.
     * Returns true when the file was trimmed.
     */
    fun trim(file: File, maxBytes: Long = 1024 * 1024, keepBytes: Int = 256 * 1024): Boolean {
        if (!file.exists() || file.length() <= maxBytes) return false
        RandomAccessFile(file, "rw").use { raf ->
            val length = raf.length()
            val start = (length - keepBytes).coerceAtLeast(0)
            val buffer = ByteArray((length - start).toInt())
            raf.seek(start)
            raf.readFully(buffer)
            val firstLine = buffer.indexOf('\n'.code.toByte()) + 1
            raf.seek(0)
            raf.write(buffer, firstLine, buffer.size - firstLine)
            raf.setLength((buffer.size - firstLine).toLong())
        }
        return true
    }

    fun lines(file: File, maxLines: Int, maxBytes: Int = 256 * 1024): List<String> {
        if (!file.exists()) return emptyList()
        RandomAccessFile(file, "r").use { raf ->
            val length = raf.length()
            val start = (length - maxBytes).coerceAtLeast(0)
            val buffer = ByteArray((length - start).toInt())
            raf.seek(start)
            raf.readFully(buffer)
            var lines = String(buffer).split('\n')
            if (start > 0) lines = lines.drop(1) // the first line is cut
            if (lines.lastOrNull()?.isEmpty() == true) lines = lines.dropLast(1)
            return lines.takeLast(maxLines)
        }
    }
}
