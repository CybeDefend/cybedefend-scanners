// Annotated test file for kotlin-jackson-unsafe-default-typing. Deliberately vulnerable: do not run.
package com.example.json

import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.json.JsonMapper
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator
import com.fasterxml.jackson.module.kotlin.jacksonObjectMapper
import org.springframework.context.annotation.Bean

class Mappers {
    fun legacy(): ObjectMapper {
        val mapper = ObjectMapper()
        // ruleid: kotlin-jackson-unsafe-default-typing
        mapper.enableDefaultTyping()
        return mapper
    }

    fun legacyTyping(): ObjectMapper {
        val mapper = jacksonObjectMapper()
        // ruleid: kotlin-jackson-unsafe-default-typing
        mapper.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL)
        return mapper
    }

    @Bean
    fun applied(): ObjectMapper = jacksonObjectMapper().apply {
        // ruleid: kotlin-jackson-unsafe-default-typing
        activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL)
    }

    fun also(): ObjectMapper = ObjectMapper().also {
        // ruleid: kotlin-jackson-unsafe-default-typing
        it.activateDefaultTyping(LaissezFaireSubTypeValidator.instance)
    }

    fun named(mapper: ObjectMapper) {
        // ruleid: kotlin-jackson-unsafe-default-typing
        mapper.activateDefaultTyping(ptv = LaissezFaireSubTypeValidator.instance, applicability = ObjectMapper.DefaultTyping.EVERYTHING)
    }

    // ruleid: kotlin-jackson-unsafe-default-typing
    fun builder(): JsonMapper = JsonMapper.builder().activateDefaultTyping(LaissezFaireSubTypeValidator.instance).build()

    fun applyAsProperty(): ObjectMapper = ObjectMapper().apply {
        // ruleid: kotlin-jackson-unsafe-default-typing
        enableDefaultTypingAsProperty(ObjectMapper.DefaultTyping.OBJECT_AND_NON_CONCRETE, "@class")
    }

    // --- negatives ---

    fun allowlisted(): ObjectMapper {
        val ptv = BasicPolymorphicTypeValidator.builder()
            .allowIfSubType("com.example.model.")
            .build()
        val mapper = jacksonObjectMapper()
        // ok: kotlin-jackson-unsafe-default-typing
        mapper.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL)
        return mapper
    }

    fun appliedAllowlisted(ptv: BasicPolymorphicTypeValidator): ObjectMapper = jacksonObjectMapper().apply {
        // ok: kotlin-jackson-unsafe-default-typing
        activateDefaultTyping(ptv)
    }

    // ok: kotlin-jackson-unsafe-default-typing
    fun plain(): ObjectMapper = jacksonObjectMapper().findAndRegisterModules()

    // ok: kotlin-jackson-unsafe-default-typing
    fun turnedOff(mapper: ObjectMapper): ObjectMapper = mapper.deactivateDefaultTyping()

    fun comment() {
        // ok: kotlin-jackson-unsafe-default-typing
        println("never call enableDefaultTyping() on a shared mapper")
    }
}

class SecurityModule {
    fun setupModule(context: com.fasterxml.jackson.databind.Module.SetupContext) {
        // ok: kotlin-jackson-unsafe-default-typing
        SecurityJackson2Modules.enableDefaultTyping(context.getOwner())
    }
}

// --- Adversarial cases ---
object Round5Mappers {
    fun restricted(): ObjectMapper {
        val validator = BasicPolymorphicTypeValidator.builder().allowIfSubType("com.example.events.").build()
        // ok: kotlin-jackson-unsafe-default-typing
        return ObjectMapper().activateDefaultTyping(validator, ObjectMapper.DefaultTyping.NON_FINAL)
    }

    fun plain(): ObjectMapper =
        // ok: kotlin-jackson-unsafe-default-typing
        jacksonObjectMapper().registerModule(JavaTimeModule())

    fun open(): ObjectMapper =
        // ruleid: kotlin-jackson-unsafe-default-typing
        ObjectMapper().enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL)
}
