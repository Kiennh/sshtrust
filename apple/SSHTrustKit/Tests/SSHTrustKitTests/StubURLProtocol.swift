import Foundation

/// Chặn URLSession trong test. Mỗi test dùng `StubURLProtocol.session(handler)`.
final class StubURLProtocol: URLProtocol, @unchecked Sendable {
    typealias Handler = @Sendable (URLRequest, Data?) -> (Int, [String: String], Data)
    nonisolated(unsafe) static var handler: Handler?
    nonisolated(unsafe) static var lastBody: Data?

    static func session(_ h: @escaping Handler) -> URLSession {
        handler = h
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [StubURLProtocol.self]
        return URLSession(configuration: cfg)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        var body: Data?
        if let s = request.httpBodyStream {
            s.open(); defer { s.close() }
            var d = Data(); var buf = [UInt8](repeating: 0, count: 4096)
            while s.hasBytesAvailable { let n = s.read(&buf, maxLength: buf.count); if n <= 0 { break }; d.append(buf, count: n) }
            body = d
        } else { body = request.httpBody }
        let (status, headers, data) = Self.handler!(request, body)
        let resp = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        // 3xx có Location: báo chuyển hướng như mạng thật (URLSession quyết định có theo hay không).
        if (300..<400).contains(status), let loc = headers["Location"], let next = URL(string: loc, relativeTo: request.url) {
            client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: next), redirectResponse: resp)
        }
        client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
