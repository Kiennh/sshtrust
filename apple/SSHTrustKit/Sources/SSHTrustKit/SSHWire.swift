import Foundation

/// Lỗi mã hóa/giải mã định dạng SSH wire.
public enum SSHWireError: Error, Equatable {
    case truncated
    case invalidFormat(String)
    case unsupportedKeyType(String)
}

/// Bộ ghi dữ liệu theo RFC 4251 (uint32, uint64, string, mpint).
public struct SSHWriter {
    public private(set) var data = Data()

    public init() {}

    public mutating func byte(_ v: UInt8) { data.append(v) }

    public mutating func uint32(_ v: UInt32) {
        data.append(contentsOf: [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)])
    }

    public mutating func string(_ bytes: Data) {
        uint32(UInt32(bytes.count))
        data.append(bytes)
    }

    public mutating func raw(_ bytes: Data) { data.append(bytes) }

    public mutating func string(_ s: String) { string(Data(s.utf8)) }

    /// mpint của số nguyên không dấu big-endian: bỏ số 0 đứng đầu, thêm 0x00 nếu bit cao bật.
    public mutating func mpint(_ unsigned: Data) {
        var b = Data(unsigned.drop(while: { $0 == 0 }))
        if let first = b.first, first & 0x80 != 0 { b.insert(0, at: 0) }
        string(b)
    }
}

/// Bộ đọc dữ liệu SSH wire.
public struct SSHReader {
    private let data: Data
    public private(set) var offset: Int

    public init(_ data: Data) {
        self.data = Data(data) // chuẩn hóa chỉ số về 0
        self.offset = 0
    }

    public var isAtEnd: Bool { offset == data.count }

    public mutating func byte() throws -> UInt8 {
        guard data.count - offset >= 1 else { throw SSHWireError.truncated }
        defer { offset += 1 }
        return data[offset]
    }

    public mutating func uint32() throws -> UInt32 {
        guard data.count - offset >= 4 else { throw SSHWireError.truncated }
        let v = data[offset..<offset + 4].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        offset += 4
        return v
    }

    public mutating func uint64() throws -> UInt64 {
        guard data.count - offset >= 8 else { throw SSHWireError.truncated }
        let v = data[offset..<offset + 8].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        offset += 8
        return v
    }

    public mutating func string() throws -> Data {
        let n = Int(try uint32())
        guard n >= 0, data.count - offset >= n else { throw SSHWireError.truncated }
        let out = Data(data[offset..<offset + n])
        offset += n
        return out
    }

    public mutating func utf8String() throws -> String {
        guard let s = String(data: try string(), encoding: .utf8) else {
            throw SSHWireError.invalidFormat("string is not valid UTF-8")
        }
        return s
    }
}
