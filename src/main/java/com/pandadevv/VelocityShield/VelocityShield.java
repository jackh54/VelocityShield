package com.pandadevv.VelocityShield;

import com.google.inject.Inject;
import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.LoginEvent;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.player.PlayerClientBrandEvent;
import com.velocitypowered.api.event.player.PlayerSettingsChangedEvent;
import com.velocitypowered.api.proxy.player.PlayerSettings;
import com.velocitypowered.api.proxy.player.SkinParts;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.Dependency;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.ProxyServer;
import com.pandadevv.VelocityShield.commands.MainCommand;
import com.pandadevv.VelocityShield.config.PluginConfig;
import com.pandadevv.VelocityShield.config.UpdateChecker;
import com.pandadevv.VelocityShield.pandaguard.PandaGuardClient;
import com.pandadevv.VelocityShield.util.LogHelper;
import com.pandadevv.VelocityShield.util.ShieldReporter;
import com.pandadevv.VelocityShield.util.VPNChecker;
import com.pandadevv.VelocityShield.util.VPNResult;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;

import org.bstats.velocity.Metrics;
import org.bstats.charts.SingleLineChart;
import org.slf4j.Logger;
import net.kyori.adventure.text.minimessage.MiniMessage;

import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

@Plugin(
        id = "velocityshield",
        name = "VelocityShield",
        version = "1.4.0",
        description = "A VPN detection plugin for Velocity",
        authors = {"PandaDevv"},
        dependencies = {@Dependency(id = "litebans", optional = true)}
)
public class VelocityShield {
    private static VelocityShield instance;
    private final ProxyServer server;
    private final Logger logger;
    private final Metrics.Factory metricsFactory;
    private final Path dataDirectory;
    private PluginConfig config;
    private VPNChecker vpnChecker;
    private ShieldReporter reporter;
    private PandaGuardClient pandaGuard;
    private volatile Object liteBansBridge;
    private MiniMessage miniMessage;
    private UpdateChecker updateChecker;
    private final AtomicInteger vpnMitigations = new AtomicInteger(0);
    private final AtomicInteger vpnMitigationsSinceLastReport = new AtomicInteger(0);
    private long startTime;

    @Inject
    public VelocityShield(ProxyServer server, Logger logger, @DataDirectory Path dataDirectory, Metrics.Factory metricsFactory) {
        this.server = server;
        this.logger = logger;
        this.dataDirectory = dataDirectory;
        this.metricsFactory = metricsFactory;
        instance = this;
        this.miniMessage = MiniMessage.miniMessage();
    }

    @Subscribe
    public void onProxyInitialization(ProxyInitializeEvent event) {
        this.startTime = System.currentTimeMillis();
        
        int pluginId = 25843;
        Metrics metrics = metricsFactory.make(this, pluginId);
        
        // Reset counter after each report to prevent wave pattern
        metrics.addCustomChart(new SingleLineChart("vpn_mitigations", () -> {
            return vpnMitigationsSinceLastReport.getAndSet(0);
        }));
        
        this.config = new PluginConfig(dataDirectory);
        this.vpnChecker = new VPNChecker(config, dataDirectory);
        this.reporter = new ShieldReporter(config);
        this.pandaGuard = new PandaGuardClient(config, logger, dataDirectory, this::onPandaGuardReady);
        pandaGuard.ensureKey();
        this.updateChecker = new UpdateChecker(this);
        this.updateChecker.checkForUpdates();
        
        CommandManager commandManager = server.getCommandManager();
        
        CommandMeta mainMeta = commandManager.metaBuilder("velocityshield")
                .aliases("vshield", "vs")
                .build();
        commandManager.register(mainMeta, new MainCommand(this));
        
        // Legacy command for backwards compatibility
        CommandMeta whitelistMeta = commandManager.metaBuilder("vshieldwhitelist")
                .aliases("vshieldwl")
                .build();
        
        SimpleCommand whitelistCommand = invocation -> {
            if (!invocation.source().hasPermission("velocityshield.whitelist")) {
                invocation.source().sendMessage(Component.text("You don't have permission to use this command!")
                    .color(NamedTextColor.RED));
                return;
            }
            
            String[] args = invocation.arguments();
            if (args.length < 2) {
                invocation.source().sendMessage(Component.text("Usage: /vshieldwhitelist <add|remove> <ip>")
                    .color(NamedTextColor.RED));
                return;
            }
            
            String action = args[0].toLowerCase();
            String ip = args[1];
            
            switch (action) {
                case "add":
                    config.addToWhitelist(ip);
                    invocation.source().sendMessage(Component.text("IP " + ip + " added to whitelist!")
                        .color(NamedTextColor.GREEN));
                    break;
                case "remove":
                    config.removeFromWhitelist(ip);
                    invocation.source().sendMessage(Component.text("IP " + ip + " removed from whitelist!")
                        .color(NamedTextColor.GREEN));
                    break;
                default:
                    invocation.source().sendMessage(Component.text("Invalid action! Use 'add' or 'remove'.")
                        .color(NamedTextColor.RED));
            }
        };
        
        commandManager.register(whitelistMeta, whitelistCommand);
        
        logger.info("VelocityShield has been enabled!");
    }

    /** Runs once, as soon as a PandaGuard key is known (at startup, or after the network is created). */
    private void onPandaGuardReady() {
        logger.info("PandaGuard is on in {} mode ({}, key: {})", config.getPandaGuardMode(),
            config.getPandaGuardEndpoint(), pandaGuard.keySource());
        pandaGuard.ping().thenAccept(ping -> {
            if (ping.claimUrl() != null) {
                logger.info("This server is protected by PandaGuard on the free plan. Claim your network to see joins, "
                    + "ban players and change what's blocked: {} (the link works for 1 hour; run /vshield claim for a new one)", ping.claimUrl());
            }
        }).exceptionally(e -> {
            logger.warn("PandaGuard: could not check the claim status: {}", e.getMessage());
            return null;
        });
        if (server.getPluginManager().isLoaded("litebans")) {
            // LiteBans types live only in LiteBansBridge; anything going wrong here
            // (missing classes, API changes) must not take VelocityShield down.
            try {
                var bridge = new com.pandadevv.VelocityShield.pandaguard.LiteBansBridge(pandaGuard, logger);
                if (config.isPandaGuardImportBans()) bridge.importActiveBansOnce(dataDirectory);
                liteBansBridge = bridge;
            } catch (Throwable t) {
                logger.warn("PandaGuard: LiteBans ban sync is off: {}", t.toString());
            }
        }
    }

    @Subscribe
    public void onProxyShutdown(ProxyShutdownEvent event) {
        if (vpnChecker != null) {
            vpnChecker.shutdown();
        }
        if (reporter != null) {
            reporter.shutdown();
        }
        if (liteBansBridge != null) {
            try {
                ((com.pandadevv.VelocityShield.pandaguard.LiteBansBridge) liteBansBridge).shutdown();
            } catch (Throwable ignored) {
            }
        }
        if (pandaGuard != null) {
            pandaGuard.shutdown();
        }
        logger.info("VelocityShield has been disabled!");
    }

    @Subscribe
    public EventTask onPlayerLogin(LoginEvent event) {
        String ip = event.getPlayer().getRemoteAddress().getAddress().getHostAddress();
        String username = event.getPlayer().getUsername();
        UUID playerUuid = event.getPlayer().getUniqueId();
        String uuid = playerUuid == null ? null : playerUuid.toString();
        String hostname = event.getPlayer().getVirtualHost().map(InetSocketAddress::getHostString).orElse(null);

        // PandaGuard is asked about every login, bypassed or not, so the compare log covers everyone.
        CompletableFuture<PandaGuardClient.Decision> pg = pandaGuard.check(ip, playerUuid, username, hostname);

        if (event.getPlayer().hasPermission("velocityshield.bypass")) {
            LogHelper.logPermissionBypass(logger, username, config.isEnableDebug());
            pg.thenAccept(d -> pandaGuard.logComparison(username, playerUuid, ip, "bypass", 0, "", d));
            return null;
        }

        if (config.isIPWhitelisted(ip)) {
            LogHelper.logWhitelistBypass(logger, username, ip, config.isEnableDebug());
            pg.thenAccept(d -> pandaGuard.logComparison(username, playerUuid, ip, "whitelisted", 0, "", d));
            return null;
        }

        if (pandaGuard.isEnforcing()) {
            return EventTask.resumeWhenComplete(pg.thenAccept(d -> handlePandaGuard(event, username, playerUuid, ip, d)));
        }

        if (config.isEnableDebug()) {
            logger.info("Checking player {} from IP: {}", username, ip);
        }

        // Runs off the event thread: several providers are queried at once, and the login
        // only resumes once they have all answered or timed out. PandaGuard (shadow mode)
        // never holds the login up: its answer is only logged next to ours.
        CompletableFuture<VPNResult> vs = vpnChecker.check(ip);
        vs.thenAcceptBoth(pg, (result, d) -> pandaGuard.logComparison(username, playerUuid, ip,
            result.isBlocked() ? "blocked" : "allowed", result.getVpnVotes(), result.getReason(), d));
        return EventTask.resumeWhenComplete(vs.thenAccept(result -> handleResult(event, username, uuid, ip, result)));
    }

    private void handlePandaGuard(LoginEvent event, String username, UUID uuid, String ip, PandaGuardClient.Decision d) {
        pandaGuard.logComparison(username, uuid, ip, "skipped", 0, "enforce mode", d);
        // No answer (timeout, outage): let them in.
        if (d == null || !d.denies()) return;
        vpnMitigations.incrementAndGet();
        vpnMitigationsSinceLastReport.incrementAndGet();
        config.logVPNDetection(username, ip, "PandaGuard " + d.decision() + " " + d.reason());
        String message = d.message() != null ? d.message() : config.getKickMessageTitle();
        event.setResult(LoginEvent.ComponentResult.denied(miniMessage.deserialize(message)));
    }

    @Subscribe
    public void onPostLogin(PostLoginEvent event) {
        pandaGuard.onJoin(event.getPlayer().getUniqueId(), event.getPlayer().getUsername(),
            event.getPlayer().getRemoteAddress().getAddress().getHostAddress());
    }

    @Subscribe
    public void onClientBrand(PlayerClientBrandEvent event) {
        if (!pandaGuard.isEnabled()) return;
        pandaGuard.clientInfo(event.getPlayer().getUniqueId()).brand = event.getBrand();
    }

    @Subscribe
    public void onSettings(PlayerSettingsChangedEvent event) {
        if (!pandaGuard.isEnabled()) return;
        PlayerSettings s = event.getPlayerSettings();
        PandaGuardClient.ClientInfo info = pandaGuard.clientInfo(event.getPlayer().getUniqueId());
        try {
            info.locale = s.getLocale() == null ? null : s.getLocale().toLanguageTag();
            info.viewDistance = (int) s.getViewDistance();
            info.chatMode = s.getChatMode() == null ? null : s.getChatMode().ordinal();
            info.mainHand = s.getMainHand() == null ? null : s.getMainHand().ordinal();
            SkinParts p = s.getSkinParts();
            if (p != null) {
                info.skinParts = (p.hasCape() ? 1 : 0) | (p.hasJacket() ? 2 : 0) | (p.hasLeftSleeve() ? 4 : 0)
                    | (p.hasRightSleeve() ? 8 : 0) | (p.hasLeftPants() ? 16 : 0) | (p.hasRightPants() ? 32 : 0)
                    | (p.hasHat() ? 64 : 0);
            }
        } catch (Throwable ignored) {
            // Settings are a nice-to-have signal; never let them break anything.
        }
    }

    @Subscribe
    public void onDisconnect(DisconnectEvent event) {
        pandaGuard.onQuit(event.getPlayer().getUniqueId(),
            event.getPlayer().getRemoteAddress().getAddress().getHostAddress());
    }

    private void handleResult(LoginEvent event, String username, String uuid, String ip, VPNResult result) {
        if (result.isBlocked()) {
            LogHelper.logVpnCheck(logger, username, ip, true, config.isEnableDebug());
            config.logVPNDetection(username, ip, result);
            vpnMitigations.incrementAndGet();
            vpnMitigationsSinceLastReport.incrementAndGet();

            Component kickMessage = Component.text()
                .append(miniMessage.deserialize(config.getKickMessageTitle()))
                .append(Component.newline())
                .append(Component.newline())
                .append(miniMessage.deserialize(config.getKickMessageBody()))
                .build();

            event.setResult(LoginEvent.ComponentResult.denied(kickMessage));
        } else {
            LogHelper.logVpnCheck(logger, username, ip, false, config.isEnableDebug());
            if (config.isEnableDebug() && result.getVpnVotes() > 0) {
                logger.info("Allowed {} despite {} - {}", username, result.getVoteSummary(), result.getReason());
            }
        }

        if (reporter != null) {
            reporter.report(username, uuid, result, result.isBlocked());
        }
    }

    public static VelocityShield getInstance() {
        return instance;
    }

    public ProxyServer getServer() {
        return server;
    }

    public Logger getLogger() {
        return logger;
    }

    public Path getDataDirectory() {
        return dataDirectory;
    }

    public PluginConfig getConfig() {
        return config;
    }

    public PandaGuardClient getPandaGuard() {
        return pandaGuard;
    }

    public ShieldReporter getReporter() {
        return reporter;
    }

    public VPNChecker getVpnChecker() {
        return vpnChecker;
    }

    public long getStartTime() {
        return startTime;
    }

    public int getVpnMitigations() {
        return vpnMitigations.get();
    }
} 