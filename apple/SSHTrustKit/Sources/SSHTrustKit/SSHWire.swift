import Foundation

/// Lỗi mã hóa/giải mã định dạng SSH wire.
public enum SSHWireError: Error, Equatable {
    case truncated
    case invalidFormat(String)
    case unsupportedKeyType(String)
}

/// Bộ ghi dữ liệu theo RFC 4251 (uint32, uint64, string, mpint).
struct SSHWriter {
    private(set) var data = Data()

    mutating func uint32(_ v: UInt32) {
        data.append(contentsOf: [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)])
    }

    mutating func string(_ bytes: Data) {
        uint32(UInt32(bytes.count))
        data.append(bytes)
    }

    mutating func raw(_ bytes: Data) { data.append(bytes) }

    mutating func string(_ s: String) { string(Data(s.utf8)) }

    /// mpint của số nguyên không dấu big-endian: bỏ số 0 đứng đầu, thêm 0x00 nếu bit cao bật.
    mutating func mpint(_ unsigned: Data) {
        var b = Data(unsigned.drop(while: { $0 == 0 }))
        if let first = b.first, first & 0x80 != 0 { b.insert(0, at: 0) }
        string(b)
    }
}

/// Bộ đọc dữ liệu SSH wire.
struct SSHReader {
    private let data: Data
    private(set) var offset: Int

    init(_ data: Data) {
        self.data = Data(data) // chuẩn hóa chỉ số về 0
        self.offset = 0
    }

    var isAtEnd: Bool { offset == data.count }

    mutating func uint32() throws -> UInt32 {
        guard data.count - offset >= 4 else { throw SSHWireError.truncated }
        let v = data[offset..<offset + 4].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        offset += 4
        return v
    }

    mutating func uint64() throws -> UInt64 {
        guard data.count - offset >= 8 else { throw SSHWireError.truncated }
        let v = data[offset..<offset + 8].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        offset += 8
        return v
    }

    mutating func string() throws -> Data {
        let n = Int(try uint32())
        guard n >= 0, data.count - offset >= n else { throw SSHWireError.truncated }
        let out = Data(data[offset..<offset + n])
        offset += n
        return out
    }

    mutating func utf8String() throws -> String {
        guard let s = String(data: try string(), encoding: .utf8) else {
            throw SSHWireError.invalidFormat("chuỗi không phải UTF-8")
        }
        return s
    }
}
