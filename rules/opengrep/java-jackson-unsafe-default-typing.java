// Annotated test file for java-jackson-unsafe-default-typing. Deliberately vulnerable: do not run.
package com.example.json;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;

public class Mappers {
    public ObjectMapper legacy() {
        ObjectMapper mapper = new ObjectMapper();
        // ruleid: java-jackson-unsafe-default-typing
        mapper.enableDefaultTyping();
        return mapper;
    }

    public ObjectMapper legacyTyping() {
        ObjectMapper mapper = new ObjectMapper();
        // ruleid: java-jackson-unsafe-default-typing
        mapper.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL);
        return mapper;
    }

    public ObjectMapper laissezFaire() {
        ObjectMapper mapper = new ObjectMapper();
        // ruleid: java-jackson-unsafe-default-typing
        mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL);
        return mapper;
    }

    public JsonMapper builder() {
        // ruleid: java-jackson-unsafe-default-typing
        return JsonMapper.builder().activateDefaultTyping(LaissezFaireSubTypeValidator.instance).build();
    }

    // --- negatives ---

    public ObjectMapper allowlisted() {
        BasicPolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
            .allowIfSubType("com.example.model.")
            .build();
        ObjectMapper mapper = new ObjectMapper();
        // ok: java-jackson-unsafe-default-typing
        mapper.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL);
        return mapper;
    }

    public ObjectMapper plain() {
        // ok: java-jackson-unsafe-default-typing
        return new ObjectMapper().findAndRegisterModules();
    }

    public ObjectMapper turnedOff(ObjectMapper mapper) {
        // ok: java-jackson-unsafe-default-typing
        return mapper.deactivateDefaultTyping();
    }
}

class SecurityModule {
    public void setupModule(com.fasterxml.jackson.databind.Module.SetupContext context) {
        // ok: java-jackson-unsafe-default-typing
        SecurityJackson2Modules.enableDefaultTyping(context.getOwner());
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_jackson_unsafe_default_typing {
    void mappers(com.fasterxml.jackson.databind.ObjectMapper m) {
        // ruleid: java-jackson-unsafe-default-typing
        m.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL);
        // ok: java-jackson-unsafe-default-typing
        m.activateDefaultTyping(BasicPolymorphicTypeValidator.builder().allowIfSubType("com.example.").build());
    }
}
