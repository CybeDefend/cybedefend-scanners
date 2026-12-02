// Annotated test file for csharp-mongodb-injection. Deliberately vulnerable: do not run.
using Microsoft.AspNetCore.Mvc;
using MongoDB.Bson;
using MongoDB.Driver;

public class UsersController : ControllerBase
{
    private readonly IMongoCollection<User> _users;
    private readonly IMongoCollection<BsonDocument> _orderCollection;

    public UsersController(IMongoClient client)
    {
        _users = client.GetDatabase("app").GetCollection<User>("users");
        _orderCollection = client.GetDatabase("app").GetCollection<BsonDocument>("orders");
    }

    [HttpGet("by-name")]
    public IActionResult ByName(string name)
    {
        // ruleid: csharp-mongodb-injection
        var user = _users.Find("{ Name: '" + name + "' }").FirstOrDefault();
        return Ok(user);
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginDto dto, string password)
    {
        var json = $"{{ Email: '{password}', Active: true }}";
        // ruleid: csharp-mongodb-injection
        var count = await _orderCollection.CountDocumentsAsync(json);
        return Ok(count);
    }

    [HttpGet("parse")]
    public IActionResult ParseFilter([FromQuery] string q)
    {
        // ruleid: csharp-mongodb-injection
        var filter = BsonDocument.Parse("{ status: '" + q + "' }");
        return Ok(_orderCollection.Find(filter).ToList());
    }

    [HttpGet("where")]
    public IActionResult Where(string min)
    {
        // ruleid: csharp-mongodb-injection
        var filter = new BsonDocument("$where", "this.total > " + min);
        return Ok(_orderCollection.Find(filter).ToList());
    }

    [HttpGet("json-def")]
    public IActionResult JsonDef(string field)
    {
        // ruleid: csharp-mongodb-injection
        var def = new JsonFilterDefinition<User>("{ " + field + ": { $exists: true } }");
        return Ok(def);
    }

    [HttpGet("typed")]
    public IActionResult Typed(string name)
    {
        // ok: csharp-mongodb-injection
        var user = _users.Find(Builders<User>.Filter.Eq(u => u.Name, name)).FirstOrDefault();
        var fb = Builders<User>.Filter;
        var f = fb.And(fb.Eq(u => u.Name, name), fb.Eq(u => u.Active, true));
        // ok: csharp-mongodb-injection
        var users = _users.Find(f).ToList();
        return Ok(users);
    }

    [HttpGet("lambda")]
    public IActionResult Lambda(string name)
    {
        // ok: csharp-mongodb-injection
        var user = _users.Find(u => u.Name == name).FirstOrDefault();
        return Ok(user);
    }

    [HttpGet("number")]
    public IActionResult Number(int age)
    {
        // ok: csharp-mongodb-injection
        var users = _users.Find("{ Age: " + age + " }").ToList();
        return Ok(users);
    }

    [HttpGet("constant")]
    public IActionResult Constant()
    {
        // ok: csharp-mongodb-injection
        var filter = BsonDocument.Parse("{ status: 'open' }");
        return Ok(_orderCollection.Find(filter).ToList());
    }
}

public class TextService
{
    public int Locate(string haystack, string needle)
    {
        // ok: csharp-mongodb-injection
        return haystack.IndexOf(needle);
    }
}
