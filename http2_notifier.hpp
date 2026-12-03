#pragma once
#include <curl/curl.h>
#include <curl/multi.h>

#include <atomic>
#include <chrono>
#include <memory>
#include <nlohmann/json_fwd.hpp>
#include <oxen/quic/loop.hpp>
#include <string>
#include <unordered_set>

#include "notification.hpp"

struct event;

namespace spns::notifier {

using namespace std::literals;

class HTTP2Notifier {
    // Must be declared before `jq` (and so ahead of the public section), which runs on it.
    oxen::quic::Loop loop;

  public:
    // Job queue on the HTTP event loop thread, on which all of the notifier's own work runs.  Can
    // also be used externally (e.g. for scheduling retries or auth token updates).  Anything still
    // pending on it when the notifier is destroyed is dropped without being run, and it cannot be
    // used at all after that.
    oxen::quic::JobQueue jq{loop};

    // Version we send in notifications indicating our version (so that, in theory, clients can
    // treat our responses differently in case we need to coordinate a behavioural change with
    // android client updates).
    static inline constexpr int VERSION = 2;

    // The fixed User Agent string, Session Push Notification Server/<VERSION>
    static const std::string user_agent;

  private:
    CURLM* multi;
    curl_socket_t sockfd;

    bool stopping = false;
    std::promise<void> last_stopped;

    std::unordered_set<CURL*> handles;

    std::chrono::milliseconds req_timeout = 10s;

    static int handle_socket_c(CURL* easy, curl_socket_t s, int action, void* userp, void* socketp);
    static int start_timeout_c(CURLM* multi, long timeout_ms, void* userp);
    static void curl_perform_c(int /*fd*/, short event, void* cctx);
    void on_timeout();
    void check_multi_info();

    ::event* ev_timeout;

    friend struct curl_context;

  protected:
    // Ignored tokens, because of a previous rejection by upstream provider.  The value is the
    // expiry after which we will try sending to this token again.
    std::unordered_map<std::string, std::chrono::system_clock::time_point> ignored;

    // Base class constructor; you must construct via a subclass, e.g. FirebaseHTTP or APNSHTTP.
    //
    // This base construct starts a thread to manage all curl connections.  The thread stops during
    // object destruction.
    HTTP2Notifier();

    // Returns the URL, headers, and body for this notification.  The headers ptr will be kept alive
    // as long as needed for the request, but can be shared if needed.  If shared, it must *not* be
    // modified after being returned from here.  (If sharing and header modifications are needed,
    // construct a new header list for future requests).
    virtual std::tuple<std::string, std::shared_ptr<curl_slist>, std::string> prepare(
            const notification& n) = 0;

    // Cancels any ongoing requests and everything pending on `jq`, after which nothing more runs
    // on the event loop thread on this object's behalf.  Does nothing if already called.
    //
    // Every subclass destructor must call this: `send_later` retries call `prepare()` from the
    // event loop thread, and by the time ~HTTP2Notifier runs the subclass's members have already
    // been destroyed and `prepare()` is a pure virtual call.
    void shutdown();

  public:
    // Gracefully stops, waiting for any currently active requests to finish before this returns.
    // Anything submitted after this is called (including pending `send_later` retries that come
    // due) is dropped.  This must not be called from within the event loop thread itself!
    void stop();

    // Stops and joins the curl thread, cancelling any ongoing requests (if the subclass destructor
    // has not already done so via `shutdown()`, as it should have).
    virtual ~HTTP2Notifier();

    // Set the timeout for future requests.  Does not affect in-progress requests.
    void set_timeout(std::chrono::milliseconds timeout);

    // Sets how many requests may share one HTTP/2 connection; once every connection is full,
    // further requests open another.  Applies to connections opened after the call.
    //
    // libcurl runs every transfer on a connection whenever its socket has activity, so the CPU
    // cost of each event grows with the number of streams in flight on that connection, and the
    // total cost with request rate times that number.  With high-latency providers (e.g. APNs at
    // ~150ms RTT) libcurl's default of 100 is reached easily and costs a full core at a few
    // hundred requests per second.
    void set_max_streams(long streams);

    // Submits a new notification message.  When the response arrives, the given callback is
    // invoked with it.
    //
    // Arguments:
    // - payload - the nonce+encrypted payload value, in raw bytes.  (Will be b64 encoded).
    // - token - the device token, some magic string given to us by the client during push
    //   registration.
    // - high_priority - true if this should be flagged as high priority, false for normal priority.
    //   Google might apparently get mad if you deliver too many "high" priority items that don't
    //   actually create notifications, so try to make this non-high for things like config messages
    //   and other namespaces that definitely aren't messages.
    //
    // When we get the response (success or failure), the callback is invoked (if given) with the
    // result code and the token so that the caller can decide what to do with it.
    //
    // The callback is *not* called if the input token is on the ignored token list, if `stop()` has
    // already been called, or if the request is cancelled (e.g. by object destruction) before the
    // request completes.
    void send(
            notification n,
            std::function<void(notification n, int code, std::string resp_body)> callback);

    // Schedules a delayed send (typically for a retry) to be called after the specified duration.
    // The first argument is the delay and the remaining arguments are to be given to send() after
    // the delay.
    void send_later(
            std::chrono::microseconds delay,
            notification n,
            std::function<void(notification n, int code, std::string resp_body)> callback);

    // Called to pass a token to be ignored, i.e. when we got a response back from Google that it is
    // invalid.  Any call to `send` with an ignored token will be dropped.
    //
    // Timeout: how long it gets ignored.  We will clear it from the ignore list after
    // (approximately) the given time.
    //
    // TODO: we should really transmit these back to the spns hivemind to be deleted from it.
    void ignore(std::string token, std::chrono::seconds ignore_for = 24h);
};

class FirebaseHTTP final : public HTTP2Notifier {
  public:
    // Constructs a curl FCM notifier.
    //
    // project_id is the App store project slug, generally something like "myproject-8b78e"
    // auth_token is the initial auth token value to send for authentication (see google_auth.hpp).
    // (Note that auth tokens only last for hours, and need to be updated periodically).
    FirebaseHTTP(std::string_view project_id, std::string_view auth_token);

    ~FirebaseHTTP() override;

    // Updates the authorization bearer token used for requests submitted after this call.  Can be
    // called from any thread.
    void update_auth_token(std::string_view auth_token);

  protected:
    std::tuple<std::string, std::shared_ptr<curl_slist>, std::string> prepare(
            const notification& n) override;

  private:
    const std::string url;

    // Contains the current request headers, which only change (for Firebase) occassionally (i.e.
    // when the auth token changes).  When such a change occurs we replace this shared pointer with
    // the new header list, but each request also has a shared_ptr copy of this (which it needs to
    // hold onto until the handle finishes).
    //
    // Atomic because `prepare()` reads this on whichever thread called `send()`, concurrently with
    // token updates.
    std::atomic<std::shared_ptr<curl_slist>> req_headers;
};

class APNSHTTP final : public HTTP2Notifier {
  public:
    // Apple provides no clear guidance on this (because it's Apple: providing clear guidance would
    // be against their corporate policy), but recommendations seem to be about a day at most but
    // there are also reports that Apple would allow it to go up to 30d if they feel like it maybe
    // who knows.
    inline static constexpr auto notify_expiry = 24h;

    // Constructs a curl APNS notifier.  `app_id` is the app bundle ID/app ID, which can optionally
    // be suffixed.  `auth_token` is a JWT bearer value to authenticate requests.  The topic is
    // fixed forever, but auth_token can be updated (Apple recommends at most every 20min, and must
    // be rotated before 1h).
    explicit APNSHTTP(std::string_view app_id, std::string_view auth_token, bool sandbox = false);

    ~APNSHTTP() override;

    // Updates the authorization bearer token used for requests submitted after this call.  Can be
    // called from any thread.
    void update_auth_token(std::string_view auth_token);

  protected:
    std::tuple<std::string, std::shared_ptr<curl_slist>, std::string> prepare(
            const notification& n) override;

  private:
    const std::string_view url_base;
    // Atomic because `prepare()` reads this on whichever thread called `send()`, concurrently with
    // token updates.
    std::atomic<std::shared_ptr<const std::string>> auth_header;
    const std::string topic_header;
};

}  // namespace spns::notifier
