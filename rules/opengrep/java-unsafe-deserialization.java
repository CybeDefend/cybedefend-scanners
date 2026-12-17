// Annotated test file for java-unsafe-deserialization. Deliberately vulnerable: do not run.
package com.example.deser;

import com.thoughtworks.xstream.XStream;
import java.beans.XMLDecoder;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.util.Base64;
import javax.servlet.http.HttpServletRequest;
import org.apache.commons.lang3.SerializationUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.LoaderOptions;

public class ImportController {
    private final XStream xstream = new XStream();

    public Object servlet(HttpServletRequest req) throws Exception {
        // ruleid: java-unsafe-deserialization
        ObjectInputStream ois = new ObjectInputStream(req.getInputStream());
        return ois.readObject();
    }

    @PostMapping("/import")
    public Object body(@RequestBody byte[] data) throws Exception {
        // ruleid: java-unsafe-deserialization
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(data))) {
            return in.readObject();
        }
    }

    @PostMapping("/token")
    public Object cookieLike(@RequestParam String state) throws Exception {
        byte[] raw = Base64.getDecoder().decode(state);
        // ruleid: java-unsafe-deserialization
        return SerializationUtils.deserialize(raw);
    }

    public Object xml(HttpServletRequest req) throws Exception {
        // ruleid: java-unsafe-deserialization
        XMLDecoder d = new XMLDecoder(req.getInputStream());
        return d.readObject();
    }

    @PostMapping("/xs")
    public Object xs(@RequestBody String xml) {
        // ruleid: java-unsafe-deserialization
        return xstream.fromXML(xml);
    }

    @PostMapping("/yaml")
    public Object yaml(@RequestBody String doc) {
        Yaml yaml = new Yaml();
        // ruleid: java-unsafe-deserialization
        return yaml.load(doc);
    }

    // --- negatives ---

    @PostMapping("/yaml-safe")
    public Object yamlSafe(@RequestBody String doc) {
        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        // ok: java-unsafe-deserialization
        return yaml.load(doc);
    }

    public Object localFile(InputStream cacheFile) throws Exception {
        // ok: java-unsafe-deserialization
        return new ObjectInputStream(cacheFile).readObject();
    }

    public Object constantResource() throws Exception {
        // ok: java-unsafe-deserialization
        return new XMLDecoder(getClass().getResourceAsStream("/defaults.xml")).readObject();
    }

    @PostMapping("/json")
    public Object json(@RequestBody String doc, com.fasterxml.jackson.databind.ObjectMapper mapper) throws Exception {
        // ok: java-unsafe-deserialization
        return mapper.readValue(doc, ImportDto.class);
    }
}

// Request inputs of JAX-RS / Quarkus / Micronaut / Vert.x / Javalin / Spark handlers.
class FrameworkSources_java_unsafe_deserialization {
    HttpServletResponse resp;
    JdbcTemplate jdbcTemplate;
    DirContext dirCtx;
    MongoCollection<Document> users;
    XPath xpathEngine;
    org.w3c.dom.Document doc;

    @GET
    @Path("/quarkus")
    public void quarkusQuery(@RestQuery String v) throws Exception {
        // ruleid: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    @Get("/micronaut")
    public void micronautQuery(@QueryValue String v) throws Exception {
        // ruleid: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    @POST
    @Consumes("text/plain")
    public void jaxrsEntity(String v) throws Exception {
        // ruleid: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    public void jaxrsUriInfo(@Context UriInfo info) throws Exception {
        String v = info.getQueryParameters().getFirst("q");
        // ruleid: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    public void micronautRequest(HttpRequest<?> request) throws Exception {
        String v = request.getParameters().get("q");
        // ruleid: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    public void vertxParam(RoutingContext rc) throws Exception {
        String v = rc.request().getParam("q");
        // ruleid: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    public void vertxJsonBody(RoutingContext rc) throws Exception {
        String v = rc.body().asJsonObject().getString("q");
        // ruleid: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    public void vertxLambda(Router router) {
        router.get("/v").handler(ctx -> {
            String v = ctx.request().getParam("q");
            // ruleid: java-unsafe-deserialization
            new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
        });
    }

    public void javalinLambda(Javalin app) {
        app.get("/j", ctx -> {
            String v = ctx.queryParam("q");
            // ruleid: java-unsafe-deserialization
            new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
        });
    }

    public void sparkRoute(Request req) throws Exception {
        String v = req.queryParams("q");
        // ruleid: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    @GET
    @Path("/count")
    public void numericParameter(int v) throws Exception {
        // ok: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    public void configValue(RoutingContext rc, JsonObject config) throws Exception {
        String v = config.getString("q");
        // ok: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    public void uriBuilderIsNotARequest() throws Exception {
        String v = UriComponentsBuilder.fromPath("/a").queryParam("x", "y").build().toString();
        // ok: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    public void vertxNumeric(RoutingContext rc) throws Exception {
        int v = Integer.parseInt(rc.request().getParam("n"));
        // ok: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }

    public void unannotatedHelper(String v) throws Exception {
        // ok: java-unsafe-deserialization
        new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(v)));
    }
}

// Fully qualified names, subclasses, other deserializers, look-ahead filters.
class Extra_java_unsafe_deserialization {
    public Object fqn(javax.servlet.http.HttpServletRequest request) throws Exception {
        // ruleid: java-unsafe-deserialization
        java.io.ObjectInputStream in = new java.io.ObjectInputStream(request.getInputStream());
        return in.readObject();
    }

    public Object cookieValue(HttpServletRequest request) throws Exception {
        for (javax.servlet.http.Cookie c : request.getCookies()) {
            byte[] raw = java.util.Base64.getDecoder().decode(c.getValue());
            // ruleid: java-unsafe-deserialization
            return new java.io.ObjectInputStream(new java.io.ByteArrayInputStream(raw)).readObject();
        }
        return null;
    }

    public Object xstreamFqn(HttpServletRequest request) {
        com.thoughtworks.xstream.XStream xs = new com.thoughtworks.xstream.XStream();
        // ruleid: java-unsafe-deserialization
        return xs.fromXML(request.getParameter("payload"));
    }

    public Object snakeYamlFqn(HttpServletRequest request) {
        // ruleid: java-unsafe-deserialization
        return new org.yaml.snakeyaml.Yaml().load(request.getParameter("doc"));
    }

    public Object hessian(HttpServletRequest request) throws Exception {
        // ruleid: java-unsafe-deserialization
        HessianInput in = new HessianInput(request.getInputStream());
        return in.readObject();
    }

    public Object filtered(HttpServletRequest request) throws Exception {
        // ok: java-unsafe-deserialization
        ValidatingObjectInputStream in = new ValidatingObjectInputStream(request.getInputStream());
        in.accept(OrderDto.class);
        return in.readObject();
    }

    public Object safeYaml(HttpServletRequest request) {
        org.yaml.snakeyaml.Yaml yaml = new org.yaml.snakeyaml.Yaml(new org.yaml.snakeyaml.constructor.SafeConstructor(new LoaderOptions()));
        // ok: java-unsafe-deserialization
        return yaml.load(request.getParameter("doc"));
    }

    public Object json(HttpServletRequest request, com.fasterxml.jackson.databind.ObjectMapper mapper) throws Exception {
        // ok: java-unsafe-deserialization
        return mapper.readValue(request.getInputStream(), OrderDto.class);
    }

    public Object localFile() throws Exception {
        // ok: java-unsafe-deserialization
        return new java.io.ObjectInputStream(new java.io.FileInputStream("/var/cache/app/state.bin")).readObject();
    }
}

// --- Flows across methods (inter-procedural analysis) ---

class PolicyImportController {
    @PostMapping("/policy")
    public Object importPolicy(@RequestBody String doc) {
        return parseSafely(doc);
    }

    @PostMapping("/policy-unsafe")
    public Object importPolicyUnsafe(@RequestBody String doc) {
        return parse(doc);
    }

    // the safe loader is built in the call itself
    private Object parseSafely(String yaml) {
        // ok: java-unsafe-deserialization
        return new Yaml(new SafeConstructor(new LoaderOptions())).load(yaml);
    }

    private Object parse(String yaml) {
        // ruleid: java-unsafe-deserialization
        return new Yaml().load(yaml);
    }
}

// --- Other libraries that build the object the stream names ---

class DeserializationOtherLibraries {
    @PostMapping("/kryo")
    public Object kryo(HttpServletRequest request, Kryo kryo) throws Exception {
        Input input = new Input(request.getInputStream());
        // ruleid: java-unsafe-deserialization
        return kryo.readClassAndObject(input);
    }

    @PostMapping("/kryo-typed")
    public Object kryoTyped(HttpServletRequest request, Kryo kryo) throws Exception {
        Input input = new Input(request.getInputStream());
        // ok: java-unsafe-deserialization
        return kryo.readObject(input, Invoice.class);
    }

    @PostMapping("/json-io")
    public Object jsonIo(@RequestBody String doc) {
        // ruleid: java-unsafe-deserialization
        return JsonReader.jsonToJava(doc);
    }

    @PostMapping("/fst")
    public Object fst(HttpServletRequest request) throws Exception {
        // ruleid: java-unsafe-deserialization
        FSTObjectInput in = new FSTObjectInput(request.getInputStream());
        return in.readObject();
    }

    @PostMapping("/yamlbeans")
    public Object yamlBeans(@RequestBody String doc) throws Exception {
        // ruleid: java-unsafe-deserialization
        return new YamlReader(doc).read();
    }
}
