// Annotated test file for java-mongodb-injection. Deliberately vulnerable: do not run.
package com.example.mongo;

import com.mongodb.BasicDBObject;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.model.Filters;
import javax.servlet.http.HttpServletRequest;
import org.bson.Document;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.BasicQuery;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.web.bind.annotation.RequestParam;

public class UserRepo {
    private MongoCollection<Document> users;
    private MongoTemplate template;

    public Object byJson(@RequestParam String filter) {
        // ruleid: java-mongodb-injection
        return users.find(Document.parse(filter)).first();
    }

    public Object login(HttpServletRequest req) {
        String q = "{ user: '" + req.getParameter("user") + "', pass: '" + req.getParameter("pass") + "' }";
        // ruleid: java-mongodb-injection
        return template.findOne(new BasicQuery(q), Object.class);
    }

    public Object where(@RequestParam String name) {
        // ruleid: java-mongodb-injection
        return users.find(new BasicDBObject("$where", "this.name == '" + name + "'")).first();
    }

    public Object filtersWhere(@RequestParam String js) {
        // ruleid: java-mongodb-injection
        return users.find(Filters.where(js)).first();
    }

    // --- negatives ---

    public Object typed(@RequestParam String name) {
        // ok: java-mongodb-injection
        return users.find(Filters.eq("name", name)).first();
    }

    public Object criteria(@RequestParam String name) {
        // ok: java-mongodb-injection
        return template.findOne(Query.query(Criteria.where("name").is(name)), Object.class);
    }

    public Object fieldValue(@RequestParam String name) {
        // ok: java-mongodb-injection
        return users.find(new BasicDBObject("name", name)).first();
    }

    public Object constant() {
        // ok: java-mongodb-injection
        return users.find(Document.parse("{ active: true }")).first();
    }
}
