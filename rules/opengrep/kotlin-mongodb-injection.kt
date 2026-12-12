// Annotated test file for kotlin-mongodb-injection. Deliberately vulnerable: do not run.
package com.example.mongo

import com.mongodb.BasicDBObject
import com.mongodb.client.MongoCollection
import com.mongodb.client.model.Filters
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import org.bson.Document
import org.springframework.data.mongodb.core.MongoTemplate
import org.springframework.data.mongodb.core.query.BasicQuery
import org.springframework.data.mongodb.core.query.Criteria
import org.springframework.data.mongodb.core.query.Query
import org.springframework.web.bind.annotation.*

data class User(val name: String, val role: String)
data class SearchRequest(val filter: String)

@RestController
class UserController(private val mongoTemplate: MongoTemplate, private val users: MongoCollection<Document>) {

    @GetMapping("/users")
    fun byName(@RequestParam name: String): List<User> {
        // ruleid: kotlin-mongodb-injection
        val q = BasicQuery("{ name: '$name' }")
        return mongoTemplate.find(q, User::class.java)
    }

    @PostMapping("/users/search")
    fun search(@RequestBody req: SearchRequest): Any {
        // ruleid: kotlin-mongodb-injection
        return users.find(Document.parse(req.filter)).toList()
    }

    @GetMapping("/users/where")
    fun where(@RequestParam cond: String): Any {
        // ruleid: kotlin-mongodb-injection
        return users.find(Filters.where("this.role == '" + cond + "'")).toList()
    }

    @GetMapping("/users/where2")
    fun where2(@RequestParam js: String): Any {
        // ruleid: kotlin-mongodb-injection
        val q = BasicDBObject("\$where", js)
        return users.find(q).toList()
    }

    @GetMapping("/users/parse")
    fun parse(@RequestHeader("X-Filter") f: String): Any {
        // ruleid: kotlin-mongodb-injection
        return users.find(BasicDBObject.parse(f)).toList()
    }

    @GetMapping("/users/kmongo")
    fun kmongo(@RequestParam role: String, col: org.litote.kmongo.coroutine.CoroutineCollection<User>): Any {
        // ruleid: kotlin-mongodb-injection
        return col.find("{role: '$role'}")
    }

    // --- negatives ---

    @GetMapping("/users/ok")
    fun byNameSafe(@RequestParam name: String): List<User> {
        // ok: kotlin-mongodb-injection
        return mongoTemplate.find(Query(Criteria.where("name").`is`(name)), User::class.java)
    }

    @GetMapping("/users/eq")
    fun eq(@RequestParam name: String): Any {
        // ok: kotlin-mongodb-injection
        return users.find(Filters.eq("name", name)).toList()
    }

    @GetMapping("/users/doc")
    fun doc(@RequestParam name: String): Any {
        // ok: kotlin-mongodb-injection
        return users.find(Document("name", name)).toList()
    }

    @GetMapping("/users/age")
    fun age(@RequestParam age: Int): List<User> {
        // ok: kotlin-mongodb-injection
        return mongoTemplate.find(BasicQuery("{ age: $age }"), User::class.java)
    }

    @GetMapping("/users/constant")
    fun constant(): List<User> {
        // ok: kotlin-mongodb-injection
        return mongoTemplate.find(BasicQuery("{ active: true }"), User::class.java)
    }

    fun internal(json: String): Any {
        // ok: kotlin-mongodb-injection
        return users.find(Document.parse(json)).toList()
    }

    @GetMapping("/users/byid")
    fun byId(@RequestParam id: String, repo: UserRepository): Any? {
        // ok: kotlin-mongodb-injection
        return repo.find(id)
    }
}

fun Application.mongoRoutes(users: MongoCollection<Document>) {
    routing {
        post("/ktor/query") {
            val body = call.receiveText()
            // ruleid: kotlin-mongodb-injection
            users.find(Document.parse(body))
        }
        get("/ktor/q") {
            val n = call.request.queryParameters["n"]
            // ruleid: kotlin-mongodb-injection
            users.deleteMany(Document.parse("""{ "name": "$n" }"""))
        }
    }
}

interface UserRepository { fun find(id: String): User? }

// --- Adversarial cases ---
@RestController
class ExtraMongo(private val collection: MongoCollection<Document>) {
    @GetMapping("/r5/where")
    fun whereClause(@RequestParam name: String): Any =
        // ruleid: kotlin-mongodb-injection
        collection.find(Document.parse("{ \"name\": \"$name\" }")).first()

    @GetMapping("/r5/ok-filters")
    fun typedFilter(@RequestParam name: String): Any =
        // ok: kotlin-mongodb-injection
        collection.find(Filters.eq("name", name)).first()

    @GetMapping("/r5/ok-document")
    fun documentValue(@RequestParam name: String): Any =
        // ok: kotlin-mongodb-injection
        collection.find(Document("name", name)).first()
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class MongodbInjectionFlowController(private val mongodbInjectionService: MongodbInjectionFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-mongodb-injection
        BasicQuery("{ name: '" + value + "' }")
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        mongodbInjectionService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        mongodbInjectionTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        mongodbInjectionService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-mongodb-injection
        BasicQuery("{ name: '" + same + "' }")
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-mongodb-injection
        BasicQuery("{ name: '" + constant + "' }")
    }

    private fun constantValue(s: String): String {
        return "fixed"
    }

    // The called function converts the value to a number first.
    @GetMapping("/flow/parsed")
    fun viaParsed(@RequestParam input: String) {
        runParsed(input)
    }

    private fun runParsed(value: String) {
        val number = value.toInt()
        // ok: kotlin-mongodb-injection
        BasicQuery("{ name: '" + number.toString() + "' }")
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = mongodbInjectionService.findRecord(input)
        // ok: kotlin-mongodb-injection
        BasicQuery("{ name: '" + record.name + "' }")
    }
}

@Service
class MongodbInjectionFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-mongodb-injection
        BasicQuery("{ name: '" + value + "' }")
    }

    suspend fun forward(value: String) {
        MongodbInjectionFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-mongodb-injection
        BasicQuery("{ name: '" + key + "' }")
        return FlowRecord("stored")
    }
}

object MongodbInjectionFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-mongodb-injection
        BasicQuery("{ name: '" + value + "' }")
    }
}

fun mongodbInjectionTopLevel(value: String) {
    // ruleid: kotlin-mongodb-injection
    BasicQuery("{ name: '" + value + "' }")
}

class FlowRecord(val name: String)
