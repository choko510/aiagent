import Foundation
import Network

/// Thin OS/ATS/TLS `URLSession` transport adapter for `client-app-ios`.
///
/// Architecture & security invariants (see `adr-ios-transport.md` and R8 A-01 / A-03 / A-08 / F1-02 / F1-03):
/// - Holds ZERO business state (all auth, workspace, chat, approval, SSE, retry, and Observe logic
///   lives exclusively in Rust `client-app-ios`).
/// - Uses a weak delegate proxy (`WeakURLSessionDelegateProxy`) so `URLSession` NEVER strongly
///   retains `IosTransportAdapter` (eliminating the classic `URLSession` retain cycle).
/// - Uses `URLSessionConfiguration.ephemeral` (no disk cache, no persistent cookie storage).
/// - Enforces strict Apple ATS & system TLS trust evaluation (NEVER bypasses TLS validation).
/// - Forbids plaintext `http://` requests, rejects credential-bearing query strings fail-closed,
///   enforces `canonicalOrigin == identity.canonicalOrigin`, and blocks ALL HTTP redirects
///   fail-closed (`completionHandler(nil)`) so `Authorization`, `Cookie`, and `X-CSRF-Token`
///   are never replayed or leaked across redirects.
/// - Stamps and echoes `TransportIdentityEnvelope` (`sessionInstanceId`, `transportInstanceId`,
///   `sessionGeneration`, `canonicalOrigin`) on every HTTP/SSE task and cancels tasks from older
///   session/transport instances immediately.
/// - Supports TOCTOU-verified file-slice chunk streaming (`upload_file_path` + offset + length +
///   `X-Chunk-Sha256`, <= 2 MiB/chunk) for attachments up to 25 MiB without >4 MiB Base64 JSON FFI blowup.
/// - Calls `urlSession.invalidateAndCancel()` explicitly on `invalidate(reason:)` (logout,
///   origin switch, and `deinit`).
final class IosTransportAdapter: NSObject {
    struct TransportIdentity: Codable, Equatable {
        let sessionInstanceId: UInt64
        let transportInstanceId: UInt64
        let sessionGeneration: UInt64
        let canonicalOrigin: String
    }

    struct QueuedRequest: Decodable {
        let request_id: String
        let generation: UInt64
        let session_epoch: UInt64
        let identity: TransportIdentity
        let method: String
        let url: String
        let headers: [String: String]
        let body: String?
        let body_base64: String?
        let upload_file_path: String?
        let upload_file_offset: UInt64?
        let upload_file_length: UInt64?
        let is_sse: Bool
        let retry_after_ms: UInt64?
    }

    struct PollRequestsEnvelope: Decodable {
        let ok: Bool
        let generation: UInt64
        let session_epoch: UInt64
        let cancelled_before_generation: UInt64
        let identity: TransportIdentity
        let requests: [QueuedRequest]
        let error: String?
    }

    private struct ActiveTaskState {
        let requestId: String
        let generation: UInt64
        let sessionEpoch: UInt64
        let identity: TransportIdentity
        let isSSE: Bool
        let originalOrigin: String
        var statusCode: Int = 0
        var responseHeaders: [String: String] = [:]
        var bodyBuffer: Data = Data()
        var sseConnectedSent: Bool = false
    }

    /// Weak proxy breaking the `URLSession` -> `delegate` strong reference cycle.
    private final class WeakURLSessionDelegateProxy: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate {
        weak var owner: IosTransportAdapter?

        init(owner: IosTransportAdapter) {
            self.owner = owner
            super.init()
        }

        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            // Fail-closed: never follow HTTP redirects on credentialed API/SSE requests.
            let _ = (session, task, response, request)
            completionHandler(nil)
        }

        func urlSession(
            _ session: URLSession,
            dataTask: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            guard let owner else {
                completionHandler(.cancel)
                return
            }
            owner.handleDidReceiveResponse(dataTask: dataTask, response: response, completionHandler: completionHandler)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
            owner?.handleDidReceiveData(dataTask: dataTask, data: data)
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            owner?.handleDidComplete(task: task, error: error)
        }
    }

    typealias ResponseSubmitHandler = (_ responseJSON: String) -> Void
    typealias SseSubmitHandler = (_ sseEventJSON: String) -> Void

    private static let maxUploadChunkBytes = 2 * 1024 * 1024
    private static let maxObserveWsFrameBytes = 2 * 1024 * 1024
    private var activeObserveWsTask: URLSessionWebSocketTask?
    private static let forbiddenQueryTokenKeys: Set<String> = [
        "token",
        "access_token",
        "bearer",
        "api_key",
        "apikey",
        "csrf",
        "csrf_token",
        "session_token",
    ]

    private let stateQueue = DispatchQueue(
        label: "com.aiagent.spaces.ios-transport-adapter",
        qos: .userInitiated
    )
    private let delegateOperationQueue: OperationQueue
    private var urlSession: URLSession?
    /// Dedicated long-lived SSE URLSession without the 300s `timeoutIntervalForResource` cap.
    private var sseUrlSession: URLSession?
    private var pathMonitor: NWPathMonitor?
    private var lastNetworkSatisfied: Bool = true
    private var isInvalidated: Bool = false

    private var activeTasks: [Int: ActiveTaskState] = [:]
    private var taskByIdentifier: [Int: URLSessionDataTask] = [:]
    private var minActiveGeneration: UInt64 = 0
    private var activeSessionInstanceId: UInt64?
    private var activeTransportInstanceId: UInt64?
    private let stagingDirectoryPath: String?

    private let onSubmitResponse: ResponseSubmitHandler
    private let onSubmitSseEvent: SseSubmitHandler
    private let onNetworkPathChanged: ((Bool) -> Void)?

    init(
        stagingDirectoryPath: String? = nil,
        onSubmitResponse: @escaping ResponseSubmitHandler,
        onSubmitSseEvent: @escaping SseSubmitHandler,
        onNetworkPathChanged: ((Bool) -> Void)? = nil
    ) {
        self.stagingDirectoryPath = stagingDirectoryPath
        self.onSubmitResponse = onSubmitResponse
        self.onSubmitSseEvent = onSubmitSseEvent
        self.onNetworkPathChanged = onNetworkPathChanged
        self.delegateOperationQueue = OperationQueue()
        self.delegateOperationQueue.name = "com.aiagent.spaces.urlsession-delegate"
        self.delegateOperationQueue.maxConcurrentOperationCount = 1
        super.init()

        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.waitsForConnectivity = false
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 300

        // Dedicated long-lived SSE session: no 300s resource timeout cap so long-lived streams stay open.
        let sseConfig = URLSessionConfiguration.ephemeral
        sseConfig.httpCookieStorage = nil
        sseConfig.httpShouldSetCookies = false
        sseConfig.urlCache = nil
        sseConfig.requestCachePolicy = .reloadIgnoringLocalCacheData
        sseConfig.waitsForConnectivity = false
        sseConfig.timeoutIntervalForRequest = 60
        sseConfig.timeoutIntervalForResource = 0

        let proxy = WeakURLSessionDelegateProxy(owner: self)
        self.urlSession = URLSession(
            configuration: config,
            delegate: proxy,
            delegateQueue: delegateOperationQueue
        )
        self.sseUrlSession = URLSession(
            configuration: sseConfig,
            delegate: proxy,
            delegateQueue: delegateOperationQueue
        )

        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self, !self.isInvalidated else { return }
            let satisfied = (path.status == .satisfied)
            let changed = (satisfied != self.lastNetworkSatisfied)
            self.lastNetworkSatisfied = satisfied
            if changed || satisfied {
                self.onNetworkPathChanged?(satisfied)
            }
        }
        monitor.start(queue: stateQueue)
        self.pathMonitor = monitor
    }

    deinit {
        pathMonitor?.cancel()
        pathMonitor = nil
        urlSession?.invalidateAndCancel()
        urlSession = nil
        sseUrlSession?.invalidateAndCancel()
        sseUrlSession = nil
        delegateOperationQueue.cancelAllOperations()
    }

    /// Permanently invalidates the underlying `URLSession`, cancels every in-flight task, and
    /// drops all queued delegate callbacks (called on logout, origin switch, and bridge deinit).
    func invalidate(reason: String) {
        let _ = reason
        stateQueue.async { [weak self] in
            guard let self else { return }
            self.isInvalidated = true
            self.minActiveGeneration &+= 1
            for (_, task) in self.taskByIdentifier {
                task.cancel()
            }
            self.taskByIdentifier.removeAll()
            self.activeTasks.removeAll()
            self.pathMonitor?.cancel()
            self.pathMonitor = nil
            self.urlSession?.invalidateAndCancel()
            self.urlSession = nil
            self.sseUrlSession?.invalidateAndCancel()
            self.sseUrlSession = nil
            self.delegateOperationQueue.cancelAllOperations()
        }
    }

    /// Processes a JSON payload returned by `aiagent_ios_poll_transport_requests_json`.
    /// Identity fence updates, generation cancellations, and request scheduling run atomically
    /// on `stateQueue` so no race can interleave stale requests with an invalidate/origin switch.
    func handlePolledRequestsJSON(_ json: String) {
        guard let data = json.data(using: .utf8),
              let envelope = try? JSONDecoder().decode(PollRequestsEnvelope.self, from: data),
              envelope.ok else {
            return
        }

        stateQueue.async { [weak self] in
            guard let self, !self.isInvalidated else { return }
            let envId = envelope.identity
            if self.activeSessionInstanceId != envId.sessionInstanceId
                || self.activeTransportInstanceId != envId.transportInstanceId {
                self.activeSessionInstanceId = envId.sessionInstanceId
                self.activeTransportInstanceId = envId.transportInstanceId
                self.cancelTasksNotMatching(
                    sessionInstanceId: envId.sessionInstanceId,
                    transportInstanceId: envId.transportInstanceId
                )
            }

            if envelope.cancelled_before_generation > self.minActiveGeneration {
                self.cancelBeforeOnStateQueue(minGeneration: envelope.cancelled_before_generation)
            }

            for req in envelope.requests {
                self.scheduleRequestOnStateQueue(req)
            }
        }
    }

    /// Cancels all active HTTP & SSE tasks whose `generation < minGeneration`.
    func cancelBefore(generation minGeneration: UInt64) {
        stateQueue.async { [weak self] in
            self?.cancelBeforeOnStateQueue(minGeneration: minGeneration)
        }
    }

    private func cancelBeforeOnStateQueue(minGeneration: UInt64) {
        if minGeneration > minActiveGeneration {
            minActiveGeneration = minGeneration
        }
        let staleIds = activeTasks
            .filter { $0.value.generation < minActiveGeneration }
            .map { $0.key }
        for taskId in staleIds {
            taskByIdentifier[taskId]?.cancel()
            taskByIdentifier.removeValue(forKey: taskId)
            activeTasks.removeValue(forKey: taskId)
        }
    }

    /// Immediately cancels every active `URLSessionDataTask` (called on `.background`).
    func cancelAll(reason: String) {
        let _ = reason
        stateQueue.async { [weak self] in
            guard let self else { return }
            self.minActiveGeneration &+= 1
            for (_, task) in self.taskByIdentifier {
                task.cancel()
            }
            self.taskByIdentifier.removeAll()
            self.activeTasks.removeAll()
        }
    }

    private func cancelTasksNotMatching(sessionInstanceId: UInt64, transportInstanceId: UInt64) {
        let staleIds = activeTasks
            .filter {
                $0.value.identity.sessionInstanceId != sessionInstanceId
                    || $0.value.identity.transportInstanceId != transportInstanceId
            }
            .map { $0.key }
        for taskId in staleIds {
            taskByIdentifier[taskId]?.cancel()
            taskByIdentifier.removeValue(forKey: taskId)
            activeTasks.removeValue(forKey: taskId)
        }
    }

    private func scheduleRequestOnStateQueue(_ req: QueuedRequest) {
        let delayMs = req.retry_after_ms ?? 0
        if delayMs > 0 {
            let deadline = DispatchTime.now() + .milliseconds(Int(min(delayMs, 30_000)))
            stateQueue.asyncAfter(deadline: deadline) { [weak self] in
                self?.startRequestOnStateQueue(req)
            }
        } else {
            startRequestOnStateQueue(req)
        }
    }

    private func startRequestOnStateQueue(_ req: QueuedRequest) {
        guard !isInvalidated, let session = (req.is_sse ? sseUrlSession : urlSession) else { return }
        if req.generation < minActiveGeneration {
            return
        }
        if let activeSid = activeSessionInstanceId, activeSid != req.identity.sessionInstanceId {
            return
        }
        if let activeTid = activeTransportInstanceId, activeTid != req.identity.transportInstanceId {
            return
        }

        guard let url = URL(string: req.url),
              let scheme = url.scheme?.lowercased(),
              scheme == "https",
              let origin = Self.canonicalOrigin(for: url) else {
            submitLocalError(
                for: req,
                message: "rejected_non_https_or_invalid_url"
            )
            return
        }

        // Enforce strict origin binding between request URL and TransportIdentityEnvelope.
        if let expectedOriginURL = URL(string: req.identity.canonicalOrigin),
           let expectedOrigin = Self.canonicalOrigin(for: expectedOriginURL),
           expectedOrigin != origin {
            submitLocalError(
                for: req,
                message: "rejected_origin_identity_mismatch"
            )
            return
        }

        // Security invariant (A-08): forbid credential-bearing query parameters.
        if Self.containsForbiddenQueryToken(url: url) {
            submitLocalError(
                for: req,
                message: "rejected_query_string_credential"
            )
            return
        }

        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = req.method
        urlRequest.cachePolicy = .reloadIgnoringLocalCacheData
        urlRequest.httpShouldHandleCookies = false
        var expectedChunkSha256: String?
        for (headerKey, headerVal) in req.headers {
            urlRequest.setValue(headerVal, forHTTPHeaderField: headerKey)
            if headerKey.caseInsensitiveCompare("X-Chunk-Sha256") == .orderedSame {
                expectedChunkSha256 = headerVal
            }
        }

        if let filePath = req.upload_file_path,
           let offset = req.upload_file_offset,
           let length = req.upload_file_length {
            guard length > 0, length <= UInt64(Self.maxUploadChunkBytes) else {
                submitLocalError(for: req, message: "invalid_upload_chunk_length")
                return
            }
            guard let sliceData = AttachmentStagingStore.readVerifiedChunkSlice(
                path: filePath,
                offset: offset,
                length: Int(length),
                expectedChunkSha256: expectedChunkSha256,
                stagingDirectoryPath: stagingDirectoryPath
            ) else {
                submitLocalError(for: req, message: "failed_to_read_or_verify_upload_chunk")
                return
            }
            urlRequest.httpBody = sliceData
        } else if let b64 = req.body_base64, let rawData = Data(base64Encoded: b64) {
            urlRequest.httpBody = rawData
        } else if let bodyText = req.body {
            urlRequest.httpBody = bodyText.data(using: .utf8)
        }

        let task = session.dataTask(with: urlRequest)
        let taskId = task.taskIdentifier
        activeTasks[taskId] = ActiveTaskState(
            requestId: req.request_id,
            generation: req.generation,
            sessionEpoch: req.session_epoch,
            identity: req.identity,
            isSSE: req.is_sse,
            originalOrigin: origin
        )
        taskByIdentifier[taskId] = task
        task.resume()
    }

    // MARK: - Delegate Handlers (invoked via WeakURLSessionDelegateProxy)

    private func handleDidReceiveResponse(
        dataTask: URLSessionDataTask,
        response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        let taskId = dataTask.taskIdentifier
        let httpResp = response as? HTTPURLResponse
        let statusCode = httpResp?.statusCode ?? 0
        let headers = Self.extractHeaders(httpResp)

        stateQueue.async { [weak self] in
            guard let self, !self.isInvalidated, var state = self.activeTasks[taskId] else {
                completionHandler(.cancel)
                return
            }
            if state.generation < self.minActiveGeneration
                || (self.activeSessionInstanceId != nil && self.activeSessionInstanceId != state.identity.sessionInstanceId)
                || (self.activeTransportInstanceId != nil && self.activeTransportInstanceId != state.identity.transportInstanceId) {
                self.activeTasks.removeValue(forKey: taskId)
                self.taskByIdentifier.removeValue(forKey: taskId)
                completionHandler(.cancel)
                return
            }

            state.statusCode = statusCode
            state.responseHeaders = headers

            if state.isSSE {
                if statusCode == 200 {
                    state.sseConnectedSent = true
                    self.activeTasks[taskId] = state
                    self.emitSseJSON(
                        requestId: state.requestId,
                        generation: state.generation,
                        sessionEpoch: state.sessionEpoch,
                        identity: state.identity,
                        status: 200,
                        connected: true,
                        disconnected: false,
                        chunk: nil,
                        error: nil
                    )
                    completionHandler(.allow)
                } else {
                    self.activeTasks.removeValue(forKey: taskId)
                    self.taskByIdentifier.removeValue(forKey: taskId)
                    self.emitSseJSON(
                        requestId: state.requestId,
                        generation: state.generation,
                        sessionEpoch: state.sessionEpoch,
                        identity: state.identity,
                        status: statusCode,
                        connected: false,
                        disconnected: true,
                        chunk: nil,
                        error: "http_status_\(statusCode)"
                    )
                    completionHandler(.cancel)
                }
            } else {
                self.activeTasks[taskId] = state
                completionHandler(.allow)
            }
        }
    }

    private func handleDidReceiveData(dataTask: URLSessionDataTask, data: Data) {
        let taskId = dataTask.taskIdentifier
        stateQueue.async { [weak self] in
            guard let self, !self.isInvalidated, var state = self.activeTasks[taskId] else { return }
            if state.generation < self.minActiveGeneration
                || (self.activeSessionInstanceId != nil && self.activeSessionInstanceId != state.identity.sessionInstanceId)
                || (self.activeTransportInstanceId != nil && self.activeTransportInstanceId != state.identity.transportInstanceId) {
                dataTask.cancel()
                self.activeTasks.removeValue(forKey: taskId)
                self.taskByIdentifier.removeValue(forKey: taskId)
                return
            }
            if state.isSSE {
                if let chunkText = String(data: data, encoding: .utf8), !chunkText.isEmpty {
                    self.emitSseJSON(
                        requestId: state.requestId,
                        generation: state.generation,
                        sessionEpoch: state.sessionEpoch,
                        identity: state.identity,
                        status: nil,
                        connected: false,
                        disconnected: false,
                        chunk: chunkText,
                        error: nil
                    )
                }
            } else {
                // Enforce 4 MiB body cap fail-closed to match Rust FFI boundary limit.
                if state.bodyBuffer.count + data.count > 4 * 1024 * 1024 {
                    self.activeTasks.removeValue(forKey: taskId)
                    self.taskByIdentifier.removeValue(forKey: taskId)
                    dataTask.cancel()
                    self.emitResponseJSON(
                        requestId: state.requestId,
                        generation: state.generation,
                        sessionEpoch: state.sessionEpoch,
                        identity: state.identity,
                        status: 0,
                        headers: [:],
                        body: nil,
                        error: "http_response_exceeds_4mib_cap"
                    )
                    return
                }
                state.bodyBuffer.append(data)
                self.activeTasks[taskId] = state
            }
        }
    }

    private func handleDidComplete(task: URLSessionTask, error: Error?) {
        let taskId = task.taskIdentifier
        stateQueue.async { [weak self] in
            guard let self, !self.isInvalidated, let state = self.activeTasks.removeValue(forKey: taskId) else {
                self?.taskByIdentifier.removeValue(forKey: taskId)
                return
            }
            self.taskByIdentifier.removeValue(forKey: taskId)

            if state.generation < self.minActiveGeneration
                || (self.activeSessionInstanceId != nil && self.activeSessionInstanceId != state.identity.sessionInstanceId)
                || (self.activeTransportInstanceId != nil && self.activeTransportInstanceId != state.identity.transportInstanceId) {
                return
            }

            if let urlErr = error as? URLError, urlErr.code == .cancelled {
                if state.isSSE {
                    self.emitSseJSON(
                        requestId: state.requestId,
                        generation: state.generation,
                        sessionEpoch: state.sessionEpoch,
                        identity: state.identity,
                        status: nil,
                        connected: false,
                        disconnected: true,
                        chunk: nil,
                        error: "cancelled"
                    )
                }
                return
            }

            if state.isSSE {
                let errReason = error.map { Self.redactedErrorDescription($0) } ?? "end_of_stream"
                self.emitSseJSON(
                    requestId: state.requestId,
                    generation: state.generation,
                    sessionEpoch: state.sessionEpoch,
                    identity: state.identity,
                    status: nil,
                    connected: false,
                    disconnected: true,
                    chunk: nil,
                    error: errReason
                )
            } else {
                let bodyText = String(data: state.bodyBuffer, encoding: .utf8)
                let errText = error.map { Self.redactedErrorDescription($0) }
                self.emitResponseJSON(
                    requestId: state.requestId,
                    generation: state.generation,
                    sessionEpoch: state.sessionEpoch,
                    identity: state.identity,
                    status: error == nil ? state.statusCode : 0,
                    headers: state.responseHeaders,
                    body: bodyText,
                    error: errText
                )
            }
        }
    }

    // MARK: - Helpers

    private func submitLocalError(for req: QueuedRequest, message: String) {
        if req.is_sse {
            emitSseJSON(
                requestId: req.request_id,
                generation: req.generation,
                sessionEpoch: req.session_epoch,
                identity: req.identity,
                status: nil,
                connected: false,
                disconnected: true,
                chunk: nil,
                error: message
            )
        } else {
            emitResponseJSON(
                requestId: req.request_id,
                generation: req.generation,
                sessionEpoch: req.session_epoch,
                identity: req.identity,
                status: 0,
                headers: [:],
                body: nil,
                error: message
            )
        }
    }

    private func emitResponseJSON(
        requestId: String,
        generation: UInt64,
        sessionEpoch: UInt64,
        identity: TransportIdentity,
        status: Int,
        headers: [String: String],
        body: String?,
        error: String?
    ) {
        guard !isInvalidated else { return }
        var payload: [String: Any] = [
            "request_id": requestId,
            "generation": generation,
            "session_epoch": sessionEpoch,
            "identity": [
                "sessionInstanceId": identity.sessionInstanceId,
                "transportInstanceId": identity.transportInstanceId,
                "sessionGeneration": identity.sessionGeneration,
                "canonicalOrigin": identity.canonicalOrigin,
            ],
            "status": status,
            "headers": headers,
        ]
        if let body {
            payload["body"] = body
        }
        if let error {
            payload["error"] = error
        }
        if let data = try? JSONSerialization.data(withJSONObject: payload),
           let json = String(data: data, encoding: .utf8) {
            onSubmitResponse(json)
        }
    }

    private func emitSseJSON(
        requestId: String,
        generation: UInt64,
        sessionEpoch: UInt64,
        identity: TransportIdentity,
        status: Int?,
        connected: Bool,
        disconnected: Bool,
        chunk: String?,
        error: String?
    ) {
        guard !isInvalidated else { return }
        var payload: [String: Any] = [
            "request_id": requestId,
            "generation": generation,
            "session_epoch": sessionEpoch,
            "identity": [
                "sessionInstanceId": identity.sessionInstanceId,
                "transportInstanceId": identity.transportInstanceId,
                "sessionGeneration": identity.sessionGeneration,
                "canonicalOrigin": identity.canonicalOrigin,
            ],
            "connected": connected,
            "disconnected": disconnected,
        ]
        if let status {
            payload["status"] = status
        }
        if let chunk {
            payload["chunk"] = chunk
        }
        if let error {
            payload["error"] = error
        }
        if let data = try? JSONSerialization.data(withJSONObject: payload),
           let json = String(data: data, encoding: .utf8) {
            onSubmitSseEvent(json)
        }
    }

    private static func containsForbiddenQueryToken(url: URL) -> Bool {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let items = components.queryItems else {
            return false
        }
        for item in items {
            if forbiddenQueryTokenKeys.contains(item.name.lowercased()) {
                return true
            }
        }
        return false
    }

    private static func extractHeaders(_ response: HTTPURLResponse?) -> [String: String] {
        guard let all = response?.allHeaderFields else { return [:] }
        var mapped: [String: String] = [:]
        for (k, v) in all {
            if let keyStr = k as? String {
                mapped[keyStr.lowercased()] = "\(v)"
            }
        }
        return mapped
    }

    private static func canonicalOrigin(for url: URL) -> String? {
        guard let scheme = url.scheme?.lowercased(),
              let host = url.host?.lowercased(),
              !host.isEmpty else {
            return nil
        }
        let port = url.port ?? (scheme == "https" ? 443 : 80)
        return "\(scheme)://\(host):\(port)"
    }

    /// Produces a safe, credential-free transport error code/description.
    private static func redactedErrorDescription(_ error: Error) -> String {
        let nsErr = error as NSError
        return "\(nsErr.domain)(\(nsErr.code))"
    }

    /// Connects an authenticated TLS `wss://` Browser Live Observation WebSocket using
    /// Apple ATS/URLSession (`Sec-WebSocket-Protocol: aiagent-observe-v1, observe-ticket.<opaque>`).
    func connectObserveWebSocket(
        wsURLString: String,
        ticket: String,
        identity: TransportIdentity,
        onBinaryFrame: @escaping (Data) -> Void,
        onTextStatus: @escaping (String) -> Void,
        onDisconnected: @escaping (String) -> Void
    ) {
        disconnectObserveWebSocket(reason: "replaced")
        guard let url = URL(string: wsURLString),
              url.scheme?.lowercased() == "wss",
              !Self.containsForbiddenQueryToken(url: url),
              let origin = Self.canonicalOrigin(for: url),
              origin == identity.canonicalOrigin.replacingOccurrences(of: "https://", with: "wss://")
                || origin.replacingOccurrences(of: "wss://", with: "https://") == identity.canonicalOrigin
        else {
            onDisconnected("invalid_observe_ws_origin_or_scheme")
            return
        }
        guard !ticket.isEmpty,
              ticket.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value < 0x7F && $0 != "," })
        else {
            onDisconnected("invalid_observe_ws_ticket")
            return
        }

        guard !isInvalidated, let session = urlSession else {
            onDisconnected("transport_invalidated")
            return
        }
        var request = URLRequest(url: url)
        request.setValue("aiagent-observe-v1, observe-ticket.\(ticket)", forHTTPHeaderField: "Sec-WebSocket-Protocol")
        let wsTask = session.webSocketTask(with: request)
        wsTask.maximumMessageSize = Self.maxObserveWsFrameBytes
        activeObserveWsTask = wsTask
        wsTask.resume()
        receiveNextObserveMessage(
            task: wsTask,
            onBinaryFrame: onBinaryFrame,
            onTextStatus: onTextStatus,
            onDisconnected: onDisconnected
        )
    }

    /// Immediately cancels and tears down any active Browser Live Observation WebSocket.
    func disconnectObserveWebSocket(reason: String) {
        if let task = activeObserveWsTask {
            task.cancel(with: .normalClosure, reason: reason.data(using: .utf8))
            activeObserveWsTask = nil
        }
    }

    private func receiveNextObserveMessage(
        task: URLSessionWebSocketTask,
        onBinaryFrame: @escaping (Data) -> Void,
        onTextStatus: @escaping (String) -> Void,
        onDisconnected: @escaping (String) -> Void
    ) {
        task.receive { [weak self] result in
            guard let self, self.activeObserveWsTask === task else { return }
            switch result {
            case .success(let message):
                switch message {
                case .data(let data):
                    if data.count <= Self.maxObserveWsFrameBytes {
                        onBinaryFrame(data)
                    } else {
                        self.disconnectObserveWebSocket(reason: "frame_too_large")
                        onDisconnected("frame_too_large")
                        return
                    }
                case .string(let text):
                    onTextStatus(text)
                @unknown default:
                    break
                }
                self.receiveNextObserveMessage(
                    task: task,
                    onBinaryFrame: onBinaryFrame,
                    onTextStatus: onTextStatus,
                    onDisconnected: onDisconnected
                )
            case .failure(let error):
                self.activeObserveWsTask = nil
                onDisconnected(Self.redactedErrorDescription(error))
            }
        }
    }
}
