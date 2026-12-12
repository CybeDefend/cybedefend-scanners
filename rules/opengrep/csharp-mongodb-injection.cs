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

// ---- Adversarial cases ----
public class Adv5MongodbInjectionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  public IActionResult Adv5Mg1(string filter) {
    // ruleid: csharp-mongodb-injection
    return Ok(_users.Find(BsonDocument.Parse(filter)).ToList()); }
  public IActionResult Adv5Mg2(string name) {
    // ok: csharp-mongodb-injection
    return Ok(_users.Find(Builders<BsonDocument>.Filter.Eq("name", name)).ToList()); }
  public IActionResult Adv5Mg3(string name) {
    // ruleid: csharp-mongodb-injection
    return Ok(_users.Find("{ name: '" + name + "' }").ToList()); }
  public IActionResult Adv5Mg4(string js) {
    // ruleid: csharp-mongodb-injection
    return Ok(_users.Find(new BsonDocument("$where", js)).ToList()); }
  public IActionResult Adv5Mg5(string name) {
    // ok: csharp-mongodb-injection
    return Ok(_users.Find(u => u["name"] == name).ToList()); }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
namespace CrossMethodSamples
{
    public class MongodbInjectionFlowController : Controller
    {
        private readonly IMongodbInjectionService _mongodbInjectionService;

        // The request value is handed to a private method of the controller.
        public IActionResult ViaPrivateMethod(string input)
        {
            RunPrivate(input);
            return Ok();
        }

        private void RunPrivate(string value)
        {
            // ruleid: csharp-mongodb-injection
            var found = _userCollection.Find("{ Name: '" + value + "' }").FirstOrDefault();
        }

        // The request value is handed to an injected service, declared by its interface.
        public IActionResult ViaService(string input)
        {
            _mongodbInjectionService.Apply(input);
            return Ok();
        }

        // Two calls deep: controller -> service -> static helper.
        public IActionResult ViaTwoCalls(string input)
        {
            _mongodbInjectionService.Forward(input);
            return Ok();
        }

        // A helper that returns its argument keeps the taint.
        public IActionResult ViaIdentity(string input)
        {
            var same = Unchanged(input);
            // ruleid: csharp-mongodb-injection
            var found = _userCollection.Find("{ Name: '" + same + "' }").FirstOrDefault();
            return Ok();
        }

        private static string Unchanged(string s)
        {
            return s;
        }

        // A helper that returns a constant, whatever it was given, drops it.
        public IActionResult ViaConstant(string input)
        {
            var constant = Constant(input);
            // ok: csharp-mongodb-injection
            var found = _userCollection.Find("{ Name: '" + constant + "' }").FirstOrDefault();
            return Ok();
        }

        private static string Constant(string s)
        {
            return "fixed";
        }

        // The called method converts the value to a number first.
        public IActionResult ViaParsed(string input)
        {
            RunParsed(input);
            return Ok();
        }

        private void RunParsed(string value)
        {
            var number = int.Parse(value);
            // ok: csharp-mongodb-injection
            var found = _userCollection.Find("{ Name: '" + number + "' }").FirstOrDefault();
        }

        // The record the service looked up is stored data, but the flow into the
        // lookup itself is followed.
        public IActionResult ViaLookup(string input)
        {
            var record = _mongodbInjectionService.FindRecord(input);
            // ok: csharp-mongodb-injection
            var found = _userCollection.Find("{ Name: '" + record.Name + "' }").FirstOrDefault();
            return Ok();
        }
    }

    public interface IMongodbInjectionService
    {
        void Apply(string value);
        void Forward(string value);
        Record FindRecord(string key);
    }

    public class MongodbInjectionService : IMongodbInjectionService
    {
        public void Apply(string value)
        {
            // ruleid: csharp-mongodb-injection
            var found = _userCollection.Find("{ Name: '" + value + "' }").FirstOrDefault();
        }

        public void Forward(string value)
        {
            MongodbInjectionHelper.Run(value);
        }

        public Record FindRecord(string key)
        {
            // ruleid: csharp-mongodb-injection
            var found = _userCollection.Find("{ Name: '" + key + "' }").FirstOrDefault();
            return new Record();
        }
    }

    public static class MongodbInjectionHelper
    {
        public static void Run(string value)
        {
            // ruleid: csharp-mongodb-injection
            var found = _userCollection.Find("{ Name: '" + value + "' }").FirstOrDefault();
        }
    }
}
