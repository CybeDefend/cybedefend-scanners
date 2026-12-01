// Annotated test file for java-ssrf. Deliberately vulnerable: do not run.
package com.example.ssrf;

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import javax.servlet.http.HttpServletRequest;
import org.apache.http.client.methods.HttpGet;
import org.jsoup.Jsoup;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.reactive.function.client.WebClient;

public class FetchController {
    private RestTemplate restTemplate;
    private WebClient webClient;
    private static final String API = "https://api.example.com/";

    @GetMapping("/fetch")
    public InputStream fetch(@RequestParam String url) throws Exception {
        // ruleid: java-ssrf
        return new URL(url).openStream();
    }

    @GetMapping("/proxy")
    public String proxy(@RequestParam("target") String target) {
        // ruleid: java-ssrf
        return restTemplate.getForObject(target, String.class);
    }

    public Object conn(HttpServletRequest req) throws Exception {
        URL u = new URL(req.getParameter("callback"));
        // ruleid: java-ssrf
        HttpURLConnection c = (HttpURLConnection) u.openConnection();
        return c.getResponseCode();
    }

    public Object webclient(@RequestParam String host) {
        // ruleid: java-ssrf
        return webClient.get().uri("http://" + host + "/status").retrieve();
    }

    public Object javaClient(@RequestParam String endpoint) throws Exception {
        // ruleid: java-ssrf
        HttpRequest r = HttpRequest.newBuilder(URI.create(endpoint)).build();
        return HttpClient.newHttpClient().send(r, null);
    }

    public Object apache(@RequestParam String image) {
        // ruleid: java-ssrf
        return new HttpGet(image);
    }

    public Object jsoup(@RequestParam String page) throws Exception {
        // ruleid: java-ssrf
        return Jsoup.connect(page).get();
    }

    // --- negatives ---

    public String fixedHost(@RequestParam String id) {
        // ok: java-ssrf
        return restTemplate.getForObject("https://api.example.com/users/" + id, String.class);
    }

    public String templateVars(@RequestParam String id) {
        // ok: java-ssrf
        return restTemplate.getForObject("https://api.example.com/users/{id}", String.class, id);
    }

    public String formatted(@RequestParam String q) {
        // ok: java-ssrf
        return restTemplate.getForObject(String.format("https://search.example.com/q?term=%s", q), String.class);
    }

    public InputStream encodedQuery(@RequestParam String q) throws Exception {
        String enc = URLEncoder.encode(q, StandardCharsets.UTF_8);
        // ok: java-ssrf
        return new URL(API + "search?q=" + enc).openStream();
    }

    public InputStream configured(String configuredUrl) throws Exception {
        // ok: java-ssrf
        return new URL(configuredUrl).openStream();
    }

    public String constant() {
        // ok: java-ssrf
        return restTemplate.getForObject("https://status.example.com/health", String.class);
    }
}
