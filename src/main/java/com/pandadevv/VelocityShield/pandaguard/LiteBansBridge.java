package com.pandadevv.VelocityShield.pandaguard;

import litebans.api.Database;
import litebans.api.Entry;
import litebans.api.Events;
import org.slf4j.Logger;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Sends LiteBans bans and unbans to PandaGuard, so it knows who is banned and can spot
 * ban evasion. Also imports the active bans (with each banned player's recent IPs from
 * LiteBans history) once per proxy.
 *
 * <p>Only loaded when LiteBans is installed: this is the one class that touches LiteBans
 * types, and VelocityShield creates it inside a try/catch, so a missing or changed
 * LiteBans never breaks the rest of the plugin.
 */
public final class LiteBansBridge {

    private static final Pattern UUID_RE = Pattern.compile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final int IMPORT_LIMIT = 20_000;
    private static final int IPS_PER_PLAYER = 5;

    private final PandaGuardClient client;
    private final Logger logger;
    private final Events.Listener listener;

    public LiteBansBridge(PandaGuardClient client, Logger logger) {
        this.client = client;
        this.logger = logger;
        this.listener = new Events.Listener() {
            @Override
            public void entryAdded(Entry entry) {
                try {
                    if (!"ban".equals(entry.getType()) || !isUuid(entry.getUuid())) return;
                    Long expires = entry.isPermanent() || entry.getDateEnd() <= 0 ? null : entry.getDateEnd() / 1000;
                    client.onBan(entry.getUuid(), null, entry.getReason(), entry.getExecutorName(), expires, entry.isIpban(), null);
                } catch (Throwable t) {
                    logger.warn("PandaGuard: could not forward a LiteBans ban: {}", t.toString());
                }
            }

            @Override
            public void entryRemoved(Entry entry) {
                try {
                    if ("ban".equals(entry.getType()) && isUuid(entry.getUuid())) client.onUnban(entry.getUuid());
                } catch (Throwable t) {
                    logger.warn("PandaGuard: could not forward a LiteBans unban: {}", t.toString());
                }
            }
        };
        Events.get().register(listener);
        logger.info("PandaGuard: LiteBans bans and unbans are sent to PandaGuard");
    }

    private static boolean isUuid(String s) {
        return s != null && UUID_RE.matcher(s).matches();
    }

    /** Imports active bans once; a marker file in the data folder stops it repeating. */
    public void importActiveBansOnce(Path dataDirectory) {
        Path marker = dataDirectory.resolve("pandaguard-bans-imported");
        if (Files.exists(marker)) return;
        // Its own thread: the import waits and retries, and must not hold up live events.
        Thread t = new Thread(() -> {
            try {
                int sent = importActiveBans();
                // Only after PandaGuard accepted every batch; otherwise the next start tries again.
                Files.writeString(marker, Instant.now() + " " + sent + " bans\n");
                logger.info("PandaGuard: imported {} active LiteBans bans", sent);
            } catch (Throwable e) {
                logger.warn("PandaGuard: LiteBans ban import failed (will retry next start): {}", e.toString());
            }
        }, "VelocityShield-PandaGuard-BanImport");
        t.setDaemon(true);
        t.start();
    }

    private int importActiveBans() throws Exception {
        long nowMs = System.currentTimeMillis();
        Map<String, String[]> bans = new HashMap<>();
        try (PreparedStatement st = Database.get().prepareStatement(
                "SELECT uuid, reason, banned_by_name, until, ipban FROM {bans} WHERE active = 1 AND (until <= 0 OR until > ?) ORDER BY id DESC LIMIT " + IMPORT_LIMIT)) {
            st.setLong(1, nowMs);
            try (ResultSet rs = st.executeQuery()) {
                while (rs.next()) {
                    String uuid = rs.getString(1);
                    if (!isUuid(uuid) || bans.containsKey(uuid)) continue;
                    long until = rs.getLong(4);
                    bans.put(uuid, new String[] {
                        rs.getString(2), rs.getString(3), until > 0 ? Long.toString(until / 1000) : null, Boolean.toString(rs.getBoolean(5))
                    });
                }
            }
        }
        if (bans.isEmpty()) return 0;

        // Recent addresses and last name of each banned player, from LiteBans' login history.
        Map<String, List<String[]>> ips = new HashMap<>();
        Map<String, String> names = new HashMap<>();
        try (PreparedStatement st = Database.get().prepareStatement(
                "SELECT h.uuid, h.ip, h.name, h.date FROM {history} h JOIN {bans} b ON b.uuid = h.uuid AND b.active = 1 "
                    + "AND (b.until <= 0 OR b.until > ?) ORDER BY h.date DESC LIMIT " + (IMPORT_LIMIT * 10))) {
            st.setLong(1, nowMs);
            try (ResultSet rs = st.executeQuery()) {
                while (rs.next()) {
                    String uuid = rs.getString(1);
                    if (!bans.containsKey(uuid)) continue;
                    names.putIfAbsent(uuid, rs.getString(3));
                    List<String[]> list = ips.computeIfAbsent(uuid, k -> new ArrayList<>());
                    String ip = rs.getString(2);
                    if (ip == null || ip.isBlank() || ip.startsWith("#") || list.size() >= IPS_PER_PLAYER) continue;
                    if (list.stream().anyMatch(x -> x[0].equals(ip))) continue;
                    Object date = rs.getObject(4);
                    String at = date instanceof java.sql.Timestamp ts ? Long.toString(ts.getTime() / 1000) : null;
                    list.add(new String[] {ip, at});
                }
            }
        }

        // Small batches (each ban is several database writes on PandaGuard's side), each
        // retried with a growing pause before giving up on the whole import.
        int sent = 0;
        com.google.gson.JsonArray batch = new com.google.gson.JsonArray();
        for (Map.Entry<String, String[]> e : bans.entrySet()) {
            String[] b = e.getValue();
            batch.add(client.banEvent(e.getKey(), names.get(e.getKey()), b[0], b[1], b[2] == null ? null : Long.parseLong(b[2]),
                Boolean.parseBoolean(b[3]), ips.get(e.getKey())));
            if (batch.size() == 20) {
                sendWithRetry(batch);
                sent += batch.size();
                batch = new com.google.gson.JsonArray();
            }
        }
        if (!batch.isEmpty()) {
            sendWithRetry(batch);
            sent += batch.size();
        }
        return sent;
    }

    private void sendWithRetry(com.google.gson.JsonArray batch) throws InterruptedException {
        for (int attempt = 1; attempt <= 6; attempt++) {
            if (client.postEvents(batch)) {
                Thread.sleep(250); // gentle on PandaGuard's rate limit
                return;
            }
            Thread.sleep(5_000L * attempt);
        }
        throw new IllegalStateException("PandaGuard did not accept the ban import");
    }

    public void shutdown() {
        try {
            Events.get().unregister(listener);
        } catch (Throwable ignored) {
        }
    }
}
