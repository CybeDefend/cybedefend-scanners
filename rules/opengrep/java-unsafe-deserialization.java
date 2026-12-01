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
