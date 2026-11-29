package com.pandadevv.VelocityShield.pandaguard;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.pandadevv.VelocityShield.config.PluginConfig;
import org.slf4j.Logger;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.FileSystems;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Talks to PandaGuard (guard.pandascript.dev): asks about each login and reports joins and quits.
 *
 * <p>In {@code shadow} mode PandaGuard is only asked and logged next to VelocityShield's own verdict
 * (compare log), so the two can be compared before switching over. In {@code enforce} mode PandaGuard
 * decides instead of the providers. Either way a timeout or error never blocks a login.
 *
 * <p>With no key in the config, a free network is created on first start and its server key is kept in
 * {@code pandaguard.key}. Until a key exists every login is allowed.
 */
public class PandaGuardClient {

    /** What PandaGuard answered. Null fields when it didn't say. */
    public record Decision(String decision, String reason, String message, boolean wouldDeny, int risk,
                           String type, Integer asn, String org, String country) {
        public boolean denies() {
            return "deny".equals(decision) || "verify".equals(decision);
        }
    }

    /** What /v1/ping said. {@code claimUrl} is null once the network has been claimed. */
    public record Ping(String network, String claimUrl) {}

    private static final String VERSION = "1.4.0";
    private static final long RETRY_START_SECONDS = 60;
    private static final long RETRY_MAX_SECONDS = 30 * 60;

    private static final String COMPARE_HEADER =
        "time,username,uuid,ip,vshield,vshield_votes,vshield_reason,pandaguard,pandaguard_reason,pg_would_deny,pg_type,pg_asn,pg_org,pg_country,pg_risk\n";

    private final PluginConfig config;
    private final Logger logger;
    private final Path compareLog;
    private final Path keyFile;
    private final Runnable onKeyReady;
    private final HttpClient http;
    private final ScheduledExecutorService background;
    private final ConcurrentLinkedQueue<JsonObject> events = new ConcurrentLinkedQueue<>();
    private final Map<UUID, Long> joinedAt = new ConcurrentHashMap<>();
    private final AtomicBoolean provisioning = new AtomicBoolean();
    private final AtomicBoolean keyReadyFired = new AtomicBoolean();
    private volatile String savedKey = "";
    private volatile Ping lastPing;
    private volatile long lastErrorLog;

    /** {@code onKeyReady} runs once, when a key (config or auto-created) is first known. */
    public PandaGuardClient(PluginConfig config, Logger logger, Path dataDirectory, Runnable onKeyReady) {
        this.config = config;
        this.logger = logger;
        this.compareLog = dataDirectory.resolve("pandaguard-compare.csv");
        this.keyFile = dataDirectory.resolve("pandaguard.key");
        this.onKeyReady = onKeyReady;
        this.background = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "VelocityShield-PandaGuard");
            t.setDaemon(true);
            return t;
        });
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
        background.scheduleWithFixedDelay(this::flushEvents, 5, 5, TimeUnit.SECONDS);
    }

    /** The key from config.yml if set, otherwise the one saved from auto-provisioning. */
    private String activeKey() {
        String configured = config.getPandaGuardApiKey();
        return configured.isBlank() ? savedKey : configured;
    }

    /** Where the key in use came from, for status output. */
    public String keySource() {
        if (!config.getPandaGuardApiKey().isBlank()) return "config.yml";
        return savedKey.isBlank() ? "none yet" : "auto-created network";
    }

    private String unknownKeyHint() {
        return config.getPandaGuardApiKey().isBlank()
            ? " (the saved key was rejected: delete pandaguard.key and restart to create a new network)"
            : " (check pandaguard.api-key)";
    }

    /** From the last ping: "claimed", "not claimed" or "unknown". */
    public String claimState() {
        Ping ping = lastPing;
        if (ping == null) return "unknown";
        return ping.claimUrl() == null ? "claimed" : "not claimed";
    }

    public boolean isEnabled() {
        return config.isPandaGuardEnabled() && !activeKey().isBlank();
    }

    /** Until a key exists the providers keep deciding, so an upgrade never leaves a server unchecked. */
    public boolean isEnforcing() {
        return config.isPandaGuardEnforcing() && !activeKey().isBlank();
    }

    // ── Key and provisioning ──

    /** Finds the key, or starts creating a network in the background. Safe to call again (e.g. on reload). */
    public void ensureKey() {
        if (!config.isPandaGuardEnabled()) return;
        if (activeKey().isBlank()) loadSavedKey();
        if (!activeKey().isBlank()) {
            if (keyReadyFired.compareAndSet(false, true)) onKeyReady.run();
            return;
        }
        if (provisioning.compareAndSet(false, true)) {
            logger.info("PandaGuard: no key yet, creating your free network. Logins are allowed until it is ready.");
            background.execute(() -> provision(0));
        }
    }

    private void loadSavedKey() {
        if (!Files.exists(keyFile)) return;
        try {
            savedKey = Files.readString(keyFile).trim();
        } catch (IOException e) {
            logger.error("PandaGuard: could not read " + keyFile.getFileName() + ": " + e.getMessage());
        }
    }

    private void provision(int attempt) {
        if (!config.isPandaGuardEnabled() || !activeKey().isBlank()) {
            provisioning.set(false);
            ensureKey();
            return;
        }
        Long retryAfter = null;
        try {
            JsonObject body = new JsonObject();
            body.addProperty("plugin", "VelocityShield");
            body.addProperty("version", VERSION);
            body.addProperty("platform", "velocity");
            HttpResponse<String> res = http.send(HttpRequest.newBuilder(uri("/v1/provision"))
                .header("Content-Type", "application/json")
                .header("User-Agent", "VelocityShield/" + VERSION)
                .timeout(Duration.ofSeconds(10))
                .POST(HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8))
                .build(), HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() == 201) {
                String key = str(JsonParser.parseString(res.body()).getAsJsonObject(), "serverKey");
                if (key == null || key.isBlank()) throw new IllegalStateException("response had no serverKey");
                savedKey = key.trim();
                saveKey(savedKey);
                provisioning.set(false);
                logger.info("PandaGuard: your free network is ready.");
                ensureKey();
                return;
            }
            logger.warn("PandaGuard: creating the network returned HTTP " + res.statusCode());
            if (res.statusCode() == 429) {
                retryAfter = res.headers().firstValue("Retry-After").map(PandaGuardClient::parseSeconds).orElse(null);
            }
        } catch (Exception e) {
            logger.warn("PandaGuard: creating the network failed: " + e.getMessage());
        }
        long delay = retryDelaySeconds(attempt, retryAfter);
        logger.warn("PandaGuard: trying again in " + delay + " s. Logins are allowed meanwhile.");
        background.schedule(() -> provision(attempt + 1), delay, TimeUnit.SECONDS);
    }

    /** 1 min doubling to 30 min; a longer Retry-After from the server wins. */
    static long retryDelaySeconds(int attempt, Long retryAfterSeconds) {
        long backoff = Math.min(RETRY_MAX_SECONDS, RETRY_START_SECONDS << Math.min(attempt, 10));
        return retryAfterSeconds == null ? backoff : Math.max(backoff, retryAfterSeconds);
    }

    /** Retry-After in seconds; null for an HTTP date or anything else unusable. */
    static Long parseSeconds(String retryAfter) {
        try {
            long seconds = Long.parseLong(retryAfter.trim());
            return seconds < 0 ? null : seconds;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** The key is a credential: owner-only where the filesystem supports it. */
    private void saveKey(String key) {
        try {
            Files.writeString(keyFile, key + "\n");
            if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
                Files.setPosixFilePermissions(keyFile, PosixFilePermissions.fromString("rw-------"));
            }
        } catch (IOException e) {
            logger.error("PandaGuard: could not save the key to " + keyFile.getFileName()
                + ". It works until restart, then a new network would be created: " + e.getMessage());
        }
    }

    /** Asks PandaGuard which network this is and whether it is still unclaimed. Fails if there is no key. */
    public CompletableFuture<Ping> ping() {
        if (!isEnabled()) {
            return CompletableFuture.failedFuture(new IllegalStateException("PandaGuard has no key yet"));
        }
        return http.sendAsync(request("/v1/ping").timeout(Duration.ofSeconds(5)).GET().build(),
                HttpResponse.BodyHandlers.ofString())
            .thenApply(res -> {
                if (res.statusCode() != 200) {
                    throw new IllegalStateException("PandaGuard ping returned HTTP " + res.statusCode());
                }
                JsonObject o = JsonParser.parseString(res.body()).getAsJsonObject();
                Ping ping = new Ping(str(o, "network"), str(o, "claimUrl"));
                lastPing = ping;
                return ping;
            });
    }

    /** Never completes exceptionally: errors and timeouts complete with null (fail open). */
    public CompletableFuture<Decision> check(String ip, UUID uuid, String username, String hostname) {
        if (!isEnabled()) return CompletableFuture.completedFuture(null);
        JsonObject body = new JsonObject();
        body.addProperty("ip", ip);
        if (uuid != null) body.addProperty("uuid", uuid.toString());
        if (username != null) body.addProperty("username", username);
        if (hostname != null) body.addProperty("hostname", hostname);
        HttpRequest request = request("/v1/check")
            .timeout(Duration.ofMillis(config.getPandaGuardTimeoutMs()))
            .POST(HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8))
            .build();
        return http.sendAsync(request, HttpResponse.BodyHandlers.ofString())
            .thenApply(res -> {
                if (res.statusCode() != 200) {
                    warn("PandaGuard check returned HTTP " + res.statusCode() + (res.statusCode() == 401 ? unknownKeyHint() : ""));
                    return null;
                }
                return parse(JsonParser.parseString(res.body()).getAsJsonObject());
            })
            .exceptionally(e -> {
                warn("PandaGuard check failed: " + e.getMessage());
                return null;
            });
    }

    private static Decision parse(JsonObject o) {
        JsonObject ip = o.has("ip") && o.get("ip").isJsonObject() ? o.getAsJsonObject("ip") : new JsonObject();
        return new Decision(
            str(o, "decision"), str(o, "reason"), str(o, "message"),
            o.has("wouldDeny") && o.get("wouldDeny").getAsBoolean(),
            o.has("risk") ? o.get("risk").getAsInt() : 0,
            str(ip, "type"),
            ip.has("asn") && !ip.get("asn").isJsonNull() ? ip.get("asn").getAsInt() : null,
            str(ip, "asOrg"), str(ip, "country"));
    }

    private static String str(JsonObject o, String key) {
        JsonElement e = o.get(key);
        return e == null || e.isJsonNull() ? null : e.getAsString();
    }

    private URI uri(String path) {
        return URI.create(config.getPandaGuardEndpoint().replaceAll("/+$", "") + path);
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(uri(path))
            .header("Authorization", "Bearer " + activeKey())
            .header("Content-Type", "application/json")
            .header("User-Agent", "VelocityShield/" + VERSION);
    }

    // ── Joins and quits ──

    public void onJoin(UUID uuid, String username, String ip) {
        if (!isEnabled()) return;
        joinedAt.put(uuid, System.currentTimeMillis());
        JsonObject e = new JsonObject();
        e.addProperty("type", "join");
        e.addProperty("uuid", uuid.toString());
        e.addProperty("username", username);
        e.addProperty("ip", ip);
        e.addProperty("at", Instant.now().getEpochSecond());
        offer(e);
        scheduleClientReport(uuid);
    }

    public void onQuit(UUID uuid, String ip) {
        clientInfo.remove(uuid);
        Long joined = joinedAt.remove(uuid);
        if (!isEnabled() || joined == null) return;
        JsonObject e = new JsonObject();
        e.addProperty("type", "quit");
        e.addProperty("uuid", uuid.toString());
        if (ip != null) e.addProperty("ip", ip);
        e.addProperty("sessionSeconds", (System.currentTimeMillis() - joined) / 1000);
        e.addProperty("at", Instant.now().getEpochSecond());
        offer(e);
    }

    // ── Client info (AFK / console client detection) ──

    /** Brand and settings as the proxy saw them; sent once, about 90 s after join. */
    public static final class ClientInfo {
        public volatile String brand;
        public volatile String locale;
        public volatile Integer viewDistance;
        public volatile Integer chatMode;
        public volatile Integer skinParts;
        public volatile Integer mainHand;
    }

    private final Map<UUID, ClientInfo> clientInfo = new ConcurrentHashMap<>();

    public ClientInfo clientInfo(UUID uuid) {
        return clientInfo.computeIfAbsent(uuid, k -> new ClientInfo());
    }

    /** Floodgate (Bedrock) players have uuids with zero high bits; their "settings" mean nothing here. */
    private static boolean isBedrock(UUID uuid) {
        return uuid.getMostSignificantBits() == 0;
    }

    private void scheduleClientReport(UUID uuid) {
        if (isBedrock(uuid)) return;
        background.schedule(() -> {
            ClientInfo info = clientInfo.remove(uuid);
            if (info == null || !joinedAt.containsKey(uuid) || !isEnabled()) return;
            JsonObject e = new JsonObject();
            e.addProperty("type", "client");
            e.addProperty("uuid", uuid.toString());
            if (info.brand != null) e.addProperty("brand", info.brand);
            if (info.locale != null) e.addProperty("locale", info.locale);
            if (info.viewDistance != null) e.addProperty("viewDistance", info.viewDistance);
            if (info.chatMode != null) e.addProperty("chatMode", info.chatMode);
            if (info.skinParts != null) e.addProperty("skinParts", info.skinParts);
            if (info.mainHand != null) e.addProperty("mainHand", info.mainHand);
            e.addProperty("at", Instant.now().getEpochSecond());
            offer(e);
        }, 90, TimeUnit.SECONDS);
    }

    // ── Bans (from LiteBans, see LiteBansBridge) ──

    public void onBan(String uuid, String username, String reason, String staff, Long expiresAt, boolean banIp, List<String[]> ips) {
        if (!isEnabled() || uuid == null) return;
        offer(banEvent(uuid, username, reason, staff, expiresAt, banIp, ips));
    }

    public JsonObject banEvent(String uuid, String username, String reason, String staff, Long expiresAt, boolean banIp, List<String[]> ips) {
        if (reason != null && reason.length() > 300) reason = reason.substring(0, 300);
        if (staff != null && staff.length() > 32) staff = staff.substring(0, 32);
        if (username != null && username.length() > 32) username = null;
        JsonObject e = new JsonObject();
        e.addProperty("type", "ban");
        e.addProperty("uuid", uuid);
        if (username != null) e.addProperty("username", username);
        if (reason != null) e.addProperty("reason", reason);
        if (staff != null) e.addProperty("staff", staff);
        if (expiresAt != null) e.addProperty("expiresAt", expiresAt);
        e.addProperty("banIp", banIp);
        if (ips != null && !ips.isEmpty()) {
            JsonArray arr = new JsonArray();
            for (String[] ip : ips) {
                JsonObject o = new JsonObject();
                o.addProperty("ip", ip[0]);
                if (ip.length > 1 && ip[1] != null) o.addProperty("at", Long.parseLong(ip[1]));
                arr.add(o);
            }
            e.add("ips", arr);
        }
        return e;
    }

    public void onUnban(String uuid) {
        if (!isEnabled() || uuid == null) return;
        JsonObject e = new JsonObject();
        e.addProperty("type", "unban");
        e.addProperty("uuid", uuid);
        offer(e);
    }

    /** Runs a task on the PandaGuard background thread (keeps database work off Velocity's threads). */
    public void runInBackground(Runnable task) {
        background.execute(task);
    }

    /** Most events kept while PandaGuard is unreachable; the oldest go first past this. */
    private static final int MAX_QUEUE = 5000;

    private void offer(JsonObject e) {
        while (events.size() >= MAX_QUEUE) events.poll();
        events.add(e);
    }

    private void flushEvents() {
        while (!events.isEmpty() && isEnabled()) {
            JsonArray batch = new JsonArray();
            JsonObject next;
            while (batch.size() < 40 && (next = events.poll()) != null) batch.add(next);
            if (batch.isEmpty()) return;
            if (!postEvents(batch)) {
                // Keep them for the next flush (every 5 s) instead of dropping them.
                for (JsonElement e : batch) offer(e.getAsJsonObject());
                return;
            }
        }
    }

    /** Sends one batch now. True only when PandaGuard accepted it. */
    public boolean postEvents(JsonArray batch) {
        try {
            JsonObject body = new JsonObject();
            body.add("events", batch);
            HttpResponse<String> res = http.send(request("/v1/events")
                .timeout(Duration.ofSeconds(15))
                .POST(HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8))
                .build(), HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() != 200) {
                warn("PandaGuard events returned HTTP " + res.statusCode());
                return false;
            }
            return true;
        } catch (Exception e) {
            warn("PandaGuard events failed: " + e.getMessage());
            return false;
        }
    }

    // ── Compare log ──

    /** Appends one CSV line with both verdicts. Runs on the background thread. */
    public void logComparison(String username, UUID uuid, String ip, String vshield, int votes, String vshieldReason, Decision pg) {
        if (!isEnabled() || !config.isPandaGuardCompareLog()) return;
        String line = String.join(",",
            Instant.now().toString(), csv(username), uuid == null ? "" : uuid.toString(), csv(ip),
            vshield, Integer.toString(votes), csv(vshieldReason),
            pg == null ? "error" : csv(pg.decision()), pg == null ? "" : csv(pg.reason()),
            pg == null ? "" : Boolean.toString(pg.wouldDeny()), pg == null ? "" : csv(pg.type()),
            pg == null || pg.asn() == null ? "" : pg.asn().toString(), pg == null ? "" : csv(pg.org()),
            pg == null ? "" : csv(pg.country()), pg == null ? "" : Integer.toString(pg.risk())) + "\n";
        background.execute(() -> {
            try {
                if (!Files.exists(compareLog)) Files.writeString(compareLog, COMPARE_HEADER, StandardOpenOption.CREATE);
                Files.writeString(compareLog, line, StandardOpenOption.APPEND);
            } catch (IOException e) {
                warn("Could not write pandaguard-compare.csv: " + e.getMessage());
            }
        });
    }

    private static String csv(String value) {
        if (value == null) return "";
        String v = value.replace("\r", " ").replace("\n", " ");
        return v.contains(",") || v.contains("\"") ? "\"" + v.replace("\"", "\"\"") + "\"" : v;
    }

    private void warn(String message) {
        long now = System.currentTimeMillis();
        if (now - lastErrorLog > 60_000) {
            lastErrorLog = now;
            logger.warn(message);
        }
    }

    public void shutdown() {
        try {
            background.submit(this::flushEvents).get(5, TimeUnit.SECONDS);
        } catch (Exception ignored) {
        }
        background.shutdown();
    }
}
