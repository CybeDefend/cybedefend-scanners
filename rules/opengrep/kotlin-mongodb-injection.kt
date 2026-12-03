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
class Round5Mongo(private val collection: MongoCollection<Document>) {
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
