package com.pandadevv.VelocityShield.util.provider;

import com.google.gson.JsonObject;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * IP2Location.io - proxy flag, ASN and country; VPN, Tor and data center flags on paid plans.
 *
 * <p>Works without an API key (1000 lookups/day per server IP). A free key raises that to
 * 50,000/month. The free answer has a single is_proxy flag; Security plan answers add a
 * proxy object with the individual flags and a usage type, which are read when present.
 * https://www.ip2location.io/
 */
public class Ip2LocationProvider extends VPNProvider {

    private final String apiKey;

    public Ip2LocationProvider(String apiKey) {
        this.apiKey = apiKey == null ? "" : apiKey.trim();
    }

    @Override
    public String name() {
        return "ip2location";
    }

    @Override
    public String signupUrl() {
        return "https://www.ip2location.io/sign-up";
    }

    @Override
    protected ProviderResult doCheck(String ip, int connectTimeout, int readTimeout) throws Exception {
        // The key goes in a header so it never shows up in a logged URL.
        Map<String, String> headers = apiKey.isEmpty() ? Map.of() : Map.of("Authorization", "Bearer " + apiKey);
        String url = "https://api.ip2location.io/?ip=" + URLEncoder.encode(ip, StandardCharsets.UTF_8);
        JsonObject root = getJson(url, connectTimeout, readTimeout, headers);

        JsonObject error = obj(root, "error");
        if (error != null) {
            throw new IllegalStateException(str(error, "error_message"));
        }
        if (!root.has("is_proxy")) {
            throw new IllegalStateException("response has no is_proxy field");
        }

        boolean proxy = bool(root, "is_proxy");
        boolean vpn = false;
        boolean tor = false;
        boolean hosting = false;
        String proxyType = null;

        // Security plan only; absent on the free and keyless answer.
        JsonObject proxyObj = obj(root, "proxy");
        if (proxyObj != null) {
            vpn = bool(proxyObj, "is_vpn");
            tor = bool(proxyObj, "is_tor");
            hosting = bool(proxyObj, "is_data_center");
            proxyType = str(proxyObj, "proxy_type");
            if ("-".equals(proxyType)) proxyType = null;
        }

        String usageType = str(root, "usage_type");
        boolean mobile = usageType != null && usageType.toUpperCase().contains("MOB");

        String asn = str(root, "asn");
        String org = str(root, "as");
        if ("-".equals(asn)) asn = null;
        if ("-".equals(org)) org = null;
        String asnLabel = ((asn == null ? "" : "AS" + asn) + " " + (org == null ? "" : org)).trim();
        String isp = str(root, "isp");

        boolean flagged = proxy || vpn || tor || hosting;

        String detail = "proxy=" + proxy
            + (proxyObj == null ? "" : ", vpn=" + vpn + ", datacenter=" + hosting)
            + (tor ? ", tor=true" : "")
            + (proxyType == null ? "" : ", proxy_type=" + proxyType)
            + (usageType == null ? "" : ", usage_type=" + usageType);

        return ProviderResult.builder(name())
            .verdict(flagged ? ProviderResult.Verdict.VPN : ProviderResult.Verdict.CLEAN)
            .detail(detail)
            .tor(tor)
            .hosting(hosting)
            .mobile(mobile)
            .isp(isp != null && !"-".equals(isp) ? isp : org)
            .asn(asnLabel.isEmpty() ? null : asnLabel)
            .country(str(root, "country_code"))
            .build();
    }
}
