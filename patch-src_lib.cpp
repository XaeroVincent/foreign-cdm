--- src/lib.cpp.orig
+++ src/lib.cpp
@@ -1,6 +1,9 @@
 #include <cerrno>
 #include <cstdlib>
 #include <cstdio>
+#include <deque>
+#include <functional>
+#include <vector>
 #include <fcntl.h>
 #include <dlfcn.h>
 #include <spawn.h>
@@ -16,6 +19,56 @@
 #include "config.h"
 #include "util.h"
 
+
+// Chromium is free to call back into the CDM *synchronously* from inside the
+// Host method it was just asked to run (e.g. CdmAdapter::RequestStorageId()
+// calls CDM::OnStorageId() before returning when there is no storage ID, and
+// CdmFileIO may call OnOpenComplete() directly on error). Here those Host
+// methods run inside a Cap'n Proto RPC handler, i.e. inside the KJ event loop,
+// where wait() is forbidden ("wait() is not allowed from within event
+// callbacks"). The worker also can't take a nested CDM call while it is still
+// blocked inside the Host call that triggered it. So such callbacks are queued
+// and delivered as soon as the outermost wait() that is currently in flight
+// returns, which is the same as the asynchronous delivery the CDM API allows.
+
+static thread_local int g_host_callback_depth = 0;
+static thread_local bool g_draining_deferred = false;
+static thread_local std::deque<std::function<void()>> g_deferred_calls;
+
+struct HostCallbackScope {
+  HostCallbackScope()  { g_host_callback_depth++; }
+  ~HostCallbackScope() { g_host_callback_depth--; }
+};
+
+template <typename Fn>
+static void call_or_defer(Fn&& fn) {
+  if (g_host_callback_depth > 0) {
+    g_deferred_calls.emplace_back(std::forward<Fn>(fn));
+  } else {
+    fn();
+  }
+}
+
+static void run_deferred_calls() {
+  if (g_draining_deferred || g_host_callback_depth > 0) {
+    return;
+  }
+  g_draining_deferred = true;
+  KJ_DEFER(g_draining_deferred = false);
+  while (!g_deferred_calls.empty()) {
+    auto fn = std::move(g_deferred_calls.front());
+    g_deferred_calls.pop_front();
+    fn();
+  }
+}
+
+// Use instead of promise.wait() for every call that originates from Chromium.
+template <typename Promise>
+static auto fcdm_wait(Promise&& promise, kj::WaitScope& scope) -> decltype(promise.wait(scope)) {
+  KJ_ON_SCOPE_SUCCESS(run_deferred_calls());
+  return promise.wait(scope);
+}
+
 static uint32_t write_input_buffer(const cdm::InputBuffer_2& source, XAlloc& allocator) {
 
   auto data = allocator.allocate(source.data_size);
@@ -60,7 +113,7 @@
     request.setAllowDistinctiveIdentifier(allow_distinctive_identifier);
     request.setAllowPersistentState(allow_persistent_state);
     request.setUseHwSecureCodecs(use_hw_secure_codecs);
-    request.send().wait(m_io.waitScope);
+    fcdm_wait(request.send(), m_io.waitScope);
     KJ_DLOG(INFO, "exiting Initialize");
   }
 
@@ -69,7 +122,7 @@
     auto request = m_cdm.getStatusForPolicyRequest();
     request.setPromiseId(promise_id);
     request.getPolicy().setMinHdcpVersion(policy.min_hdcp_version);
-    request.send().wait(m_io.waitScope);
+    fcdm_wait(request.send(), m_io.waitScope);
     KJ_DLOG(INFO, "exiting GetStatusForPolicy");
   }
 
@@ -78,7 +131,7 @@
     auto request = m_cdm.setServerCertificateRequest();
     request.setPromiseId(promise_id);
     request.setServerCertificateData(kj::arrayPtr(server_certificate_data, server_certificate_data_size));
-    request.send().wait(m_io.waitScope);
+    fcdm_wait(request.send(), m_io.waitScope);
     KJ_DLOG(INFO, "exiting SetServerCertificate");
   }
 
@@ -90,7 +143,7 @@
     request.setSessionType(session_type);
     request.setInitDataType(init_data_type);
     request.setInitData(kj::arrayPtr(init_data, init_data_size));
-    request.send().wait(m_io.waitScope);
+    fcdm_wait(request.send(), m_io.waitScope);
     KJ_DLOG(INFO, "exiting CreateSessionAndGenerateRequest");
   }
 
@@ -104,7 +157,7 @@
     request.setPromiseId(promise_id);
     request.setSessionId(kj::StringPtr(session_id, session_id_size));
     request.setResponse(kj::arrayPtr(response, response_size));
-    request.send().wait(m_io.waitScope);
+    fcdm_wait(request.send(), m_io.waitScope);
     KJ_DLOG(INFO, "exiting UpdateSession");
   }
 
@@ -113,7 +166,7 @@
     auto request = m_cdm.closeSessionRequest();
     request.setPromiseId(promise_id);
     request.setSessionId(kj::StringPtr(session_id, session_id_size));
-    request.send().wait(m_io.waitScope);
+    fcdm_wait(request.send(), m_io.waitScope);
     KJ_DLOG(INFO, "exiting CloseSession");
   }
 
@@ -125,7 +178,7 @@
     KJ_DLOG(INFO, "TimerExpired", context);
     auto request = m_cdm.timerExpiredRequest();
     request.setContext(reinterpret_cast<uint64_t>(context));
-    request.send().wait(m_io.waitScope);
+    fcdm_wait(request.send(), m_io.waitScope);
     KJ_DLOG(INFO, "exiting TimerExpired");
   }
 
@@ -138,7 +191,7 @@
     uint32_t offset = write_input_buffer(encrypted_buffer, m_allocator);
     request.setEncryptedBufferOffset(offset);
 
-    auto response = request.send().wait(m_io.waitScope);
+    auto response = fcdm_wait(request.send(), m_io.waitScope);
     auto status   = static_cast<cdm::Status>(response.getStatus());
 
     m_allocator.forget();
@@ -180,7 +233,7 @@
       req_video_decoder_config.setExtraData(kj::arrayPtr(video_decoder_config.extra_data, video_decoder_config.extra_data_size));
       req_video_decoder_config.setEncryptionScheme(static_cast<uint32_t>(video_decoder_config.encryption_scheme));
     }
-    auto response = request.send().wait(m_io.waitScope);
+    auto response = fcdm_wait(request.send(), m_io.waitScope);
     auto status   = static_cast<cdm::Status>(response.getStatus());
 
     KJ_DLOG(INFO, "exiting InitializeVideoDecoder", status);
@@ -191,7 +244,7 @@
     KJ_DLOG(INFO, "DeinitializeDecoder", decoder_type);
     auto request = m_cdm.deinitializeDecoderRequest();
     request.setDecoderType(decoder_type);
-    request.send().wait(m_io.waitScope);
+    fcdm_wait(request.send(), m_io.waitScope);
     KJ_DLOG(INFO, "exiting DeinitializeDecoder");
   }
 
@@ -199,7 +252,7 @@
     KJ_DLOG(INFO, "ResetDecoder", decoder_type);
     auto request = m_cdm.resetDecoderRequest();
     request.setDecoderType(decoder_type);
-    request.send().wait(m_io.waitScope);
+    fcdm_wait(request.send(), m_io.waitScope);
     KJ_DLOG(INFO, "exiting ResetDecoder");
   }
 
@@ -212,7 +265,7 @@
     uint32_t offset = write_input_buffer(encrypted_buffer, m_allocator);
     request.setEncryptedBufferOffset(offset);
 
-    auto response = request.send().wait(m_io.waitScope);
+    auto response = fcdm_wait(request.send(), m_io.waitScope);
     auto status   = static_cast<cdm::Status>(response.getStatus());
 
     m_allocator.forget();
@@ -254,21 +307,27 @@
 
   void OnQueryOutputProtectionStatus(cdm::QueryResult result, uint32_t link_mask, uint32_t output_protection_mask) override {
     KJ_DLOG(INFO, "OnQueryOutputProtectionStatus", result, link_mask, output_protection_mask);
-    auto request = m_cdm.onQueryOutputProtectionStatusRequest();
-    request.setResult(result);
-    request.setLinkMask(link_mask);
-    request.setOutputProtectionMask(output_protection_mask);
-    request.send().wait(m_io.waitScope);
-    KJ_DLOG(INFO, "exiting OnQueryOutputProtectionStatus");
+    call_or_defer([this, result, link_mask, output_protection_mask]() {
+      auto request = m_cdm.onQueryOutputProtectionStatusRequest();
+      request.setResult(result);
+      request.setLinkMask(link_mask);
+      request.setOutputProtectionMask(output_protection_mask);
+      fcdm_wait(request.send(), m_io.waitScope);
+      KJ_DLOG(INFO, "exiting OnQueryOutputProtectionStatus");
+    });
   }
 
   void OnStorageId(uint32_t version, const uint8_t* storage_id, uint32_t storage_id_size) override {
     KJ_DLOG(INFO, "OnStorageId", version, storage_id, storage_id_size);
-    auto request = m_cdm.onStorageIdRequest();
-    request.setVersion(version);
-    request.setStorageId(kj::arrayPtr(storage_id, storage_id_size));
-    request.send().wait(m_io.waitScope);
-    KJ_DLOG(INFO, "exiting OnStorageId");
+    // The caller's buffer is only valid for the duration of this call.
+    std::vector<uint8_t> storage_id_copy(storage_id, storage_id + (storage_id != nullptr ? storage_id_size : 0));
+    call_or_defer([this, version, storage_id_copy = std::move(storage_id_copy)]() {
+      auto request = m_cdm.onStorageIdRequest();
+      request.setVersion(version);
+      request.setStorageId(kj::arrayPtr(storage_id_copy.data(), storage_id_copy.size()));
+      fcdm_wait(request.send(), m_io.waitScope);
+      KJ_DLOG(INFO, "exiting OnStorageId");
+    });
   }
 
   void Destroy() override {
@@ -300,6 +359,7 @@
 public:
 
   kj::Promise<void> open(OpenContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "open");
     auto file_name = context.getParams().getFileName();
     m_file_io->Open(file_name.begin(), file_name.size());
@@ -308,6 +368,7 @@
   }
 
   kj::Promise<void> read(ReadContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "read");
     m_file_io->Read();
     KJ_DLOG(INFO, "exiting read");
@@ -315,6 +376,7 @@
   }
 
   kj::Promise<void> write(WriteContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "write");
     auto data = context.getParams().getData();
     m_file_io->Write(data.begin(), data.size());
@@ -323,6 +385,7 @@
   }
 
   kj::Promise<void> close(CloseContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "close");
     m_file_io->Close();
     KJ_DLOG(INFO, "exiting close");
@@ -340,27 +403,34 @@
 
   void OnOpenComplete(cdm::FileIOClient::Status status) override {
     KJ_DLOG(INFO, "OnOpenComplete", static_cast<uint32_t>(status));
-    auto request = m_client.onOpenCompleteRequest();
-    request.setStatus(static_cast<uint32_t>(status));
-    request.send().wait(io.waitScope);
-    KJ_DLOG(INFO, "exiting OnOpenComplete");
+    call_or_defer([this, status]() {
+      auto request = m_client.onOpenCompleteRequest();
+      request.setStatus(static_cast<uint32_t>(status));
+      fcdm_wait(request.send(), io.waitScope);
+      KJ_DLOG(INFO, "exiting OnOpenComplete");
+    });
   }
 
   void OnReadComplete(cdm::FileIOClient::Status status, const uint8_t* data, uint32_t data_size) override {
     KJ_DLOG(INFO, "OnReadComplete", static_cast<uint32_t>(status));
-    auto request = m_client.onReadCompleteRequest();
-    request.setStatus(static_cast<uint32_t>(status));
-    request.setData(kj::arrayPtr(data, data_size));
-    request.send().wait(io.waitScope);
-    KJ_DLOG(INFO, "exiting OnReadComplete");
+    std::vector<uint8_t> data_copy(data, data + (data != nullptr ? data_size : 0));
+    call_or_defer([this, status, data_copy = std::move(data_copy)]() {
+      auto request = m_client.onReadCompleteRequest();
+      request.setStatus(static_cast<uint32_t>(status));
+      request.setData(kj::arrayPtr(data_copy.data(), data_copy.size()));
+      fcdm_wait(request.send(), io.waitScope);
+      KJ_DLOG(INFO, "exiting OnReadComplete");
+    });
   }
 
   void OnWriteComplete(cdm::FileIOClient::Status status) override {
     KJ_DLOG(INFO, "OnWriteComplete", static_cast<uint32_t>(status));
-    auto request = m_client.onWriteCompleteRequest();
-    request.setStatus(static_cast<uint32_t>(status));
-    request.send().wait(io.waitScope);
-    KJ_DLOG(INFO, "exiting OnWriteComplete");
+    call_or_defer([this, status]() {
+      auto request = m_client.onWriteCompleteRequest();
+      request.setStatus(static_cast<uint32_t>(status));
+      fcdm_wait(request.send(), io.waitScope);
+      KJ_DLOG(INFO, "exiting OnWriteComplete");
+    });
   }
 
   FileIOClientWrapper(FileIOClientProxy::Client&& client) : m_client(client) {}
@@ -377,6 +447,7 @@
 public:
 
   kj::Promise<void> setTimer(SetTimerContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "setTimer");
     auto delay_ms = context.getParams().getDelayMs();
     auto context_ = reinterpret_cast<void*>(context.getParams().getContext());
@@ -386,6 +457,7 @@
   }
 
   kj::Promise<void> onInitialized(OnInitializedContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "onInitialized");
     auto success = context.getParams().getSuccess();
     m_host->OnInitialized(success);
@@ -394,6 +466,7 @@
   }
 
   kj::Promise<void> onResolveKeyStatusPromise(OnResolveKeyStatusPromiseContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "onResolveKeyStatusPromise");
     auto promise_id = context.getParams().getPromiseId();
     auto key_status = context.getParams().getKeyStatus();
@@ -403,6 +476,7 @@
   }
 
   kj::Promise<void> onResolveNewSessionPromise(OnResolveNewSessionPromiseContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "onResolveNewSessionPromise");
     auto promise_id = context.getParams().getPromiseId();
     auto session_id = context.getParams().getSessionId();
@@ -412,6 +486,7 @@
   }
 
   kj::Promise<void> onResolvePromise(OnResolvePromiseContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "onResolvePromise");
     auto promise_id = context.getParams().getPromiseId();
     m_host->OnResolvePromise(promise_id);
@@ -420,6 +495,7 @@
   }
 
   kj::Promise<void> onRejectPromise(OnRejectPromiseContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "onRejectPromise");
     auto promise_id    = context.getParams().getPromiseId();
     auto exception     = context.getParams().getException();
@@ -431,6 +507,7 @@
   }
 
   kj::Promise<void> onSessionMessage(OnSessionMessageContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "onSessionMessage");
     auto session_id   = context.getParams().getSessionId();
     auto message_type = context.getParams().getMessageType();
@@ -441,6 +518,7 @@
   }
 
   kj::Promise<void> onSessionKeysChange(OnSessionKeysChangeContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "onSessionKeysChange");
 
     auto session_id                = context.getParams().getSessionId();
@@ -461,6 +539,7 @@
   }
 
   kj::Promise<void> onExpirationChange(OnExpirationChangeContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "onExpirationChange");
     auto session_id      = context.getParams().getSessionId();
     auto new_expiry_time = context.getParams().getNewExpiryTime();
@@ -470,6 +549,7 @@
   }
 
   kj::Promise<void> onSessionClosed(OnSessionClosedContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "onSessionClosed");
     auto session_id = context.getParams().getSessionId();
     m_host->OnSessionClosed(session_id.begin(), session_id.size());
@@ -478,6 +558,7 @@
   }
 
   kj::Promise<void> queryOutputProtectionStatus(QueryOutputProtectionStatusContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "queryOutputProtectionStatus");
     m_host->QueryOutputProtectionStatus();
     KJ_DLOG(INFO, "exiting queryOutputProtectionStatus");
@@ -486,6 +567,7 @@
 
   //TODO: who is supposed to dispose of the FileIO object?
   kj::Promise<void> createFileIO(CreateFileIOContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "createFileIO");
     auto file_io_client = context.getParams().getClient();
     auto file_io = m_host->CreateFileIO(new FileIOClientWrapper(kj::mv(file_io_client)));
@@ -497,6 +579,7 @@
   }
 
   kj::Promise<void> requestStorageId(RequestStorageIdContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "requestStorageId");
     auto version = context.getParams().getVersion();
     m_host->RequestStorageId(version);
@@ -505,6 +588,7 @@
   }
 
   kj::Promise<void> reportMetrics(ReportMetricsContext context) override {
+    HostCallbackScope host_callback_scope;
     KJ_DLOG(INFO, "reportMetrics");
     auto metric_name = static_cast<cdm::MetricName>(context.getParams().getMetricName());
     auto value       = context.getParams().getValue();
