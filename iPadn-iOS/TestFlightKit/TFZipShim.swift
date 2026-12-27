import Foundation
import Compression

// Reimplementation of the tf_* C shims TFSINF.swift links against.
// The public apple_auth archive does not export them, so the fork
// provides them here: a minimal ZIP reader (stored + deflate, CRC
// verified) and an add/replace-member archive rewrite for SINF blobs.

private var tfLastError = UnsafeMutablePointer<CChar>.allocate(capacity: 512)

private func tfSetError(_ message: String) {
    let bytes = Array(message.utf8.prefix(511))
    for (i, b) in bytes.enumerated() { tfLastError[i] = CChar(bitPattern: b) }
    tfLastError[bytes.count] = 0
}

private let crcTable: [UInt32] = (0..<256).map { i -> UInt32 in
    var c = UInt32(i)
    for _ in 0..<8 { c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1 }
    return c
}

private func crc32(_ data: Data) -> UInt32 {
    var crc: UInt32 = 0xFFFF_FFFF
    for byte in data {
        crc = crcTable[Int((crc ^ UInt32(byte)) & 0xFF)] ^ (crc >> 8)
    }
    return crc ^ 0xFFFF_FFFF
}

private struct ZipEntry {
    var name: String
    var method: UInt16
    var crc: UInt32
    var compressedSize: UInt64
    var uncompressedSize: UInt64
    var localOffset: UInt64
    var externalAttrs: UInt32
    var modTime: UInt16
    var modDate: UInt16
}

private final class ZipHandle {
    let path: String
    var entries: [ZipEntry] = []
    var cNames: [UnsafeMutablePointer<CChar>] = []

    init(path: String) { self.path = path }

    deinit { for p in cNames { free(p) } }
}

private func readExact(_ handle: FileHandle, at offset: UInt64, count: Int) -> Data? {
    do {
        try handle.seek(toOffset: offset)
        let data = try handle.read(upToCount: count) ?? Data()
        return data.count == count ? data : nil
    } catch { return nil }
}

private extension Data {
    func u16(_ offset: Int) -> UInt16 {
        UInt16(self[offset]) | UInt16(self[offset + 1]) << 8
    }
    func u32(_ offset: Int) -> UInt32 {
        UInt32(u16(offset)) | UInt32(u16(offset + 2)) << 16
    }
    func u64(_ offset: Int) -> UInt64 {
        UInt64(u32(offset)) | UInt64(u32(offset + 4)) << 32
    }
}

private func parseCentralDirectory(path: String) -> [ZipEntry]? {
    guard let handle = FileHandle(forReadingAtPath: path) else {
        tfSetError("cannot open \(path)")
        return nil
    }
    defer { try? handle.close() }
    let fileSize: UInt64
    do { fileSize = try handle.seekToEnd() } catch {
        tfSetError("cannot seek \(path)")
        return nil
    }
    let tailCount = Int(min(fileSize, 65_557))
    guard let tail = readExact(handle, at: fileSize - UInt64(tailCount), count: tailCount) else {
        tfSetError("cannot read end of \(path)")
        return nil
    }
    var eocdOffset: Int?
    if tailCount >= 22 {
        for i in stride(from: tailCount - 22, through: 0, by: -1) where tail.u32(i) == 0x0605_4B50 {
            if i + 22 + Int(tail.u16(i + 20)) == tailCount { eocdOffset = i; break }
        }
    }
    guard let eocd = eocdOffset else {
        tfSetError("no end-of-central-directory in \(path)")
        return nil
    }
    var count = UInt64(tail.u16(eocd + 10))
    var cdSize = UInt64(tail.u32(eocd + 12))
    var cdOffset = UInt64(tail.u32(eocd + 16))
    if count == 0xFFFF || cdSize == 0xFFFF_FFFF || cdOffset == 0xFFFF_FFFF {
        // ZIP64 locator sits right before the EOCD.
        let locator = eocd - 20
        guard locator >= 0, tail.u32(locator) == 0x0706_4B50,
              let zip64 = readExact(handle, at: tail.u64(locator + 8), count: 56),
              zip64.u32(0) == 0x0606_4B50 else {
            tfSetError("bad ZIP64 locator in \(path)")
            return nil
        }
        count = zip64.u64(32)
        cdSize = zip64.u64(40)
        cdOffset = zip64.u64(48)
    }
    guard cdSize <= 512 << 20, let cd = readExact(handle, at: cdOffset, count: Int(cdSize)) else {
        tfSetError("cannot read central directory of \(path)")
        return nil
    }
    var entries: [ZipEntry] = []
    var pos = 0
    while pos + 46 <= cd.count, cd.u32(pos) == 0x0201_4B50 {
        let nameLen = Int(cd.u16(pos + 28))
        let extraLen = Int(cd.u16(pos + 30))
        let commentLen = Int(cd.u16(pos + 32))
        guard pos + 46 + nameLen + extraLen + commentLen <= cd.count else { break }
        let name = String(decoding: cd[(pos + 46)..<(pos + 46 + nameLen)], as: UTF8.self)
        var compSize = UInt64(cd.u32(pos + 20))
        var uncompSize = UInt64(cd.u32(pos + 24))
        var localOffset = UInt64(cd.u32(pos + 42))
        // ZIP64 extra field: values in order uncompressed, compressed, offset.
        var extraPos = pos + 46 + nameLen
        let extraEnd = extraPos + extraLen
        while extraPos + 4 <= extraEnd {
            let tag = cd.u16(extraPos)
            let size = Int(cd.u16(extraPos + 2))
            if tag == 0x0001 {
                var p = extraPos + 4
                if uncompSize == 0xFFFF_FFFF, p + 8 <= extraEnd { uncompSize = cd.u64(p); p += 8 }
                if compSize == 0xFFFF_FFFF, p + 8 <= extraEnd { compSize = cd.u64(p); p += 8 }
                if localOffset == 0xFFFF_FFFF, p + 8 <= extraEnd { localOffset = cd.u64(p) }
            }
            extraPos += 4 + size
        }
        entries.append(ZipEntry(name: name, method: cd.u16(pos + 10), crc: cd.u32(pos + 16),
                                compressedSize: compSize, uncompressedSize: uncompSize,
                                localOffset: localOffset, externalAttrs: cd.u32(pos + 38),
                                modTime: cd.u16(pos + 12), modDate: cd.u16(pos + 14)))
        pos += 46 + nameLen + extraLen + commentLen
    }
    guard UInt64(entries.count) == count else {
        tfSetError("central directory truncated in \(path)")
        return nil
    }
    return entries
}

private func readEntryData(path: String, entry: ZipEntry) -> Data? {
    guard let handle = FileHandle(forReadingAtPath: path) else { return nil }
    defer { try? handle.close() }
    guard let header = readExact(handle, at: entry.localOffset, count: 30),
          header.u32(0) == 0x0403_4B50 else {
        tfSetError("bad local header for \(entry.name)")
        return nil
    }
    let dataOffset = entry.localOffset + 30 + UInt64(header.u16(26)) + UInt64(header.u16(28))
    guard entry.compressedSize <= 2 << 30,
          let compressed = readExact(handle, at: dataOffset, count: Int(entry.compressedSize)) else {
        tfSetError("cannot read \(entry.name)")
        return nil
    }
    let result: Data
    switch entry.method {
    case 0:
        result = compressed
    case 8:
        guard entry.uncompressedSize <= 2 << 30 else {
            tfSetError("\(entry.name) too large")
            return nil
        }
        var output = Data(count: Int(entry.uncompressedSize))
        let written = output.withUnsafeMutableBytes { dst in
            compressed.withUnsafeBytes { src in
                compression_decode_buffer(
                    dst.bindMemory(to: UInt8.self).baseAddress!, Int(entry.uncompressedSize),
                    src.bindMemory(to: UInt8.self).baseAddress!, compressed.count,
                    nil, COMPRESSION_ZLIB)
            }
        }
        guard written == Int(entry.uncompressedSize) else {
            tfSetError("inflate failed for \(entry.name)")
            return nil
        }
        result = output
    default:
        tfSetError("unsupported compression method \(entry.method) for \(entry.name)")
        return nil
    }
    guard crc32(result) == entry.crc else {
        tfSetError("CRC mismatch for \(entry.name)")
        return nil
    }
    return result
}

@_cdecl("tf_last_error")
public func tf_last_error() -> UnsafePointer<CChar>? {
    UnsafePointer(tfLastError)
}

@_cdecl("tf_free")
public func tf_free(_ pointer: UnsafeMutableRawPointer?) {
    free(pointer)
}

@_cdecl("tf_zip_open_read")
public func tf_zip_open_read(_ path: UnsafePointer<CChar>?) -> OpaquePointer? {
    guard let path else { tfSetError("null path"); return nil }
    let handle = ZipHandle(path: String(cString: path))
    guard let entries = parseCentralDirectory(path: handle.path) else { return nil }
    handle.entries = entries
    handle.cNames = entries.map { strdup($0.name)! }
    return OpaquePointer(Unmanaged.passRetained(handle).toOpaque())
}

@_cdecl("tf_zip_close_read")
public func tf_zip_close_read(_ pointer: OpaquePointer?) {
    guard let pointer else { return }
    Unmanaged<ZipHandle>.fromOpaque(UnsafeRawPointer(pointer)).release()
}

private func zipHandle(_ pointer: OpaquePointer?) -> ZipHandle? {
    guard let pointer else { return nil }
    return Unmanaged<ZipHandle>.fromOpaque(UnsafeRawPointer(pointer)).takeUnretainedValue()
}

@_cdecl("tf_zip_count")
public func tf_zip_count(_ pointer: OpaquePointer?) -> Int32 {
    Int32(zipHandle(pointer)?.entries.count ?? 0)
}

@_cdecl("tf_zip_name")
public func tf_zip_name(_ pointer: OpaquePointer?, _ index: UInt32) -> UnsafePointer<CChar>? {
    guard let handle = zipHandle(pointer), Int(index) < handle.cNames.count else { return nil }
    return UnsafePointer(handle.cNames[Int(index)])
}

@_cdecl("tf_zip_read")
public func tf_zip_read(_ pointer: OpaquePointer?, _ entry: UnsafePointer<CChar>?,
                        _ data: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
                        _ size: UnsafeMutablePointer<UInt32>?) -> Int32 {
    guard let handle = zipHandle(pointer), let entry, let data, let size else {
        tfSetError("bad arguments to tf_zip_read")
        return 0
    }
    let name = String(cString: entry)
    guard let found = handle.entries.first(where: { $0.name == name }) else {
        tfSetError("no member \(name)")
        return 0
    }
    guard let bytes = readEntryData(path: handle.path, entry: found) else { return 0 }
    let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: max(bytes.count, 1))
    bytes.copyBytes(to: buffer, count: bytes.count)
    data.pointee = buffer
    size.pointee = UInt32(bytes.count)
    return 1
}

private func appendU16(_ data: inout Data, _ value: UInt16) {
    data.append(UInt8(value & 0xFF)); data.append(UInt8(value >> 8))
}

private func appendU32(_ data: inout Data, _ value: UInt32) {
    appendU16(&data, UInt16(value & 0xFFFF)); appendU16(&data, UInt16(value >> 16))
}

private func appendU64(_ data: inout Data, _ value: UInt64) {
    appendU32(&data, UInt32(value & 0xFFFF_FFFF)); appendU32(&data, UInt32(value >> 32))
}

@_cdecl("tf_add_sinf")
public func tf_add_sinf(_ ipa: UnsafePointer<CChar>?, _ entry: UnsafePointer<CChar>?,
                        _ data: UnsafePointer<UInt8>?, _ size: UInt32) -> Int32 {
    guard let ipa, let entry, let data else {
        tfSetError("bad arguments to tf_add_sinf")
        return 0
    }
    let path = String(cString: ipa)
    let entryName = String(cString: entry)
    let payload = Data(bytes: data, count: Int(size))
    guard let entries = parseCentralDirectory(path: path),
          let source = FileHandle(forReadingAtPath: path) else { return 0 }
    defer { try? source.close() }

    let tempPath = path + ".tf-tmp"
    FileManager.default.createFile(atPath: tempPath, contents: nil)
    guard let out = FileHandle(forWritingAtPath: tempPath) else {
        tfSetError("cannot create \(tempPath)")
        return 0
    }
    var written: UInt64 = 0
    var central = Data()
    var count = 0

    func emit(_ chunk: Data) -> Bool {
        do { try out.write(contentsOf: chunk) } catch { return false }
        written += UInt64(chunk.count)
        return true
    }

    func centralRecord(name: String, method: UInt16, crc: UInt32, compSize: UInt64,
                       uncompSize: UInt64, offset: UInt64, attrs: UInt32,
                       modTime: UInt16, modDate: UInt16) {
        let nameBytes = Data(name.utf8)
        let needsZip64 = compSize >= 0xFFFF_FFFF || uncompSize >= 0xFFFF_FFFF || offset >= 0xFFFF_FFFF
        appendU32(&central, 0x0201_4B50)
        appendU16(&central, needsZip64 ? 45 : 20) // version made by
        appendU16(&central, needsZip64 ? 45 : 20) // version needed
        appendU16(&central, 0x0800) // UTF-8 names
        appendU16(&central, method)
        appendU16(&central, modTime)
        appendU16(&central, modDate)
        appendU32(&central, crc)
        appendU32(&central, compSize >= 0xFFFF_FFFF ? 0xFFFF_FFFF : UInt32(compSize))
        appendU32(&central, uncompSize >= 0xFFFF_FFFF ? 0xFFFF_FFFF : UInt32(uncompSize))
        appendU16(&central, UInt16(nameBytes.count))
        var extra = Data()
        if needsZip64 {
            var body = Data()
            if uncompSize >= 0xFFFF_FFFF { appendU64(&body, uncompSize) }
            if compSize >= 0xFFFF_FFFF { appendU64(&body, compSize) }
            if offset >= 0xFFFF_FFFF { appendU64(&body, offset) }
            appendU16(&extra, 0x0001)
            appendU16(&extra, UInt16(body.count))
            extra.append(body)
        }
        appendU16(&central, UInt16(extra.count))
        appendU16(&central, 0) // comment
        appendU16(&central, 0) // disk
        appendU16(&central, 0) // internal attrs
        appendU32(&central, attrs)
        appendU32(&central, offset >= 0xFFFF_FFFF ? 0xFFFF_FFFF : UInt32(offset))
        central.append(nameBytes)
        central.append(extra)
        count += 1
    }

    // Copy every existing member's raw local record, except the one replaced.
    for existing in entries where existing.name != entryName {
        guard let header = readExact(source, at: existing.localOffset, count: 30),
              header.u32(0) == 0x0403_4B50 else {
            tfSetError("bad local header for \(existing.name)")
            try? out.close(); try? FileManager.default.removeItem(atPath: tempPath)
            return 0
        }
        let recordLength = 30 + UInt64(header.u16(26)) + UInt64(header.u16(28)) + existing.compressedSize
        let newOffset = written
        var remaining = recordLength
        var cursor = existing.localOffset
        var ok = true
        while remaining > 0 {
            let chunkCount = Int(min(remaining, 1 << 20))
            guard let chunk = readExact(source, at: cursor, count: chunkCount), emit(chunk) else {
                ok = false; break
            }
            cursor += UInt64(chunkCount)
            remaining -= UInt64(chunkCount)
        }
        guard ok else {
            tfSetError("copy failed for \(existing.name)")
            try? out.close(); try? FileManager.default.removeItem(atPath: tempPath)
            return 0
        }
        centralRecord(name: existing.name, method: existing.method, crc: existing.crc,
                      compSize: existing.compressedSize, uncompSize: existing.uncompressedSize,
                      offset: newOffset, attrs: existing.externalAttrs,
                      modTime: existing.modTime, modDate: existing.modDate)
    }

    // Append the SINF member, stored uncompressed.
    let payloadCRC = crc32(payload)
    let nameBytes = Data(entryName.utf8)
    var local = Data()
    appendU32(&local, 0x0403_4B50)
    appendU16(&local, 20)
    appendU16(&local, 0x0800)
    appendU16(&local, 0) // stored
    appendU16(&local, 0) // time
    appendU16(&local, 0x21) // date: 1980-01-01
    appendU32(&local, payloadCRC)
    appendU32(&local, UInt32(payload.count))
    appendU32(&local, UInt32(payload.count))
    appendU16(&local, UInt16(nameBytes.count))
    appendU16(&local, 0)
    local.append(nameBytes)
    let sinfOffset = written
    guard emit(local), emit(payload) else {
        tfSetError("write failed for \(entryName)")
        try? out.close(); try? FileManager.default.removeItem(atPath: tempPath)
        return 0
    }
    centralRecord(name: entryName, method: 0, crc: payloadCRC,
                  compSize: UInt64(payload.count), uncompSize: UInt64(payload.count),
                  offset: sinfOffset, attrs: 0o100644 << 16, modTime: 0, modDate: 0x21)

    let cdOffset = written
    guard emit(central) else {
        tfSetError("write failed for central directory")
        try? out.close(); try? FileManager.default.removeItem(atPath: tempPath)
        return 0
    }
    let needsZip64 = cdOffset >= 0xFFFF_FFFF || UInt64(central.count) >= 0xFFFF_FFFF || count >= 0xFFFF
    if needsZip64 {
        var zip64 = Data()
        appendU32(&zip64, 0x0606_4B50)
        appendU64(&zip64, 44)
        appendU16(&zip64, 45)
        appendU16(&zip64, 45)
        appendU32(&zip64, 0)
        appendU32(&zip64, 0)
        appendU64(&zip64, UInt64(count))
        appendU64(&zip64, UInt64(count))
        appendU64(&zip64, UInt64(central.count))
        appendU64(&zip64, cdOffset)
        let zip64Offset = written
        var locator = Data()
        appendU32(&locator, 0x0706_4B50)
        appendU32(&locator, 0)
        appendU64(&locator, zip64Offset)
        appendU32(&locator, 1)
        guard emit(zip64), emit(locator) else {
            tfSetError("write failed for ZIP64 end")
            try? out.close(); try? FileManager.default.removeItem(atPath: tempPath)
            return 0
        }
    }
    var eocd = Data()
    appendU32(&eocd, 0x0605_4B50)
    appendU16(&eocd, 0)
    appendU16(&eocd, 0)
    appendU16(&eocd, count >= 0xFFFF ? 0xFFFF : UInt16(count))
    appendU16(&eocd, count >= 0xFFFF ? 0xFFFF : UInt16(count))
    appendU32(&eocd, UInt64(central.count) >= 0xFFFF_FFFF ? 0xFFFF_FFFF : UInt32(central.count))
    appendU32(&eocd, cdOffset >= 0xFFFF_FFFF ? 0xFFFF_FFFF : UInt32(cdOffset))
    appendU16(&eocd, 0)
    guard emit(eocd) else {
        tfSetError("write failed for end of central directory")
        try? out.close(); try? FileManager.default.removeItem(atPath: tempPath)
        return 0
    }
    do { try out.close() } catch {
        tfSetError("close failed for \(tempPath)")
        try? FileManager.default.removeItem(atPath: tempPath)
        return 0
    }
    do {
        try FileManager.default.removeItem(atPath: path)
        try FileManager.default.moveItem(atPath: tempPath, toPath: path)
    } catch {
        tfSetError("replace failed for \(path): \(error)")
        return 0
    }
    return 1
}
