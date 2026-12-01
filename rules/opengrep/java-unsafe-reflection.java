// Annotated test file for java-unsafe-reflection. Deliberately vulnerable: do not run.
package com.example.reflect;

import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.RequestParam;

public class PluginController {
    public Object create(@RequestParam String type) throws Exception {
        // ruleid: java-unsafe-reflection
        Class<?> c = Class.forName("com.example.handlers." + type);
        return c.getDeclaredConstructor().newInstance();
    }

    public Object load(HttpServletRequest req) throws Exception {
        String name = req.getParameter("class");
        // ruleid: java-unsafe-reflection
        return getClass().getClassLoader().loadClass(name);
    }

    public Object ctx(@RequestParam("impl") String impl) throws Exception {
        // ruleid: java-unsafe-reflection
        return Thread.currentThread().getContextClassLoader().loadClass(impl);
    }

    // --- negatives ---

    public Object constant() throws Exception {
        // ok: java-unsafe-reflection
        return Class.forName("org.postgresql.Driver");
    }

    public Object configured(String driverClass) throws Exception {
        // ok: java-unsafe-reflection
        return Class.forName(driverClass);
    }

    public Object allowlisted(@RequestParam String type) throws Exception {
        Class<?> c;
        switch (type) {
            case "csv": c = CsvHandler.class; break;
            default: c = JsonHandler.class;
        }
        // ok: java-unsafe-reflection
        return c.getDeclaredConstructor().newInstance();
    }

    public Object viaBuilder(@RequestParam String module) throws Exception {
        StringBuilder sb = new StringBuilder("com.example.modules.");
        sb.append(module);
        // ruleid: java-unsafe-reflection
        return Class.forName(sb.toString());
    }

}
