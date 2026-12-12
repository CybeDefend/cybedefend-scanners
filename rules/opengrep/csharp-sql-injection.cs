// Annotated test file for csharp-sql-injection. Deliberately vulnerable: do not run.
using System.Data.SqlClient;
using System.Text;
using Dapper;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Samples
{
    public class UsersController : Controller
    {
        private readonly AppDbContext _db;
        private readonly SqlConnection _connection;

        [HttpGet]
        public IActionResult ByName(string name)
        {
            // ruleid: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", _connection);
            return Ok(cmd.ExecuteScalar());
        }

        public IActionResult Search([FromQuery] string term)
        {
            var sql = $"SELECT * FROM Products WHERE Title LIKE '%{term}%'";
            using var cmd = _connection.CreateCommand();
            // ruleid: csharp-sql-injection
            cmd.CommandText = sql;
            return Ok();
        }

        public IActionResult Sort(string column)
        {
            var sb = new StringBuilder("SELECT * FROM Orders ORDER BY ");
            sb.Append(column);
            // ruleid: csharp-sql-injection
            var rows = _db.Orders.FromSqlRaw(sb.ToString()).ToList();
            return Ok(rows);
        }

        [HttpPost]
        public IActionResult Delete([FromBody] DeleteRequest request)
        {
            // ruleid: csharp-sql-injection
            _db.Database.ExecuteSqlRaw("DELETE FROM Items WHERE Owner = '" + request.Owner + "'");
            return Ok();
        }

        public IActionResult Dapper()
        {
            string city = Request.Query["city"];
            // ruleid: csharp-sql-injection
            var people = _connection.Query<Person>("SELECT * FROM People WHERE City = '" + city + "'");
            return Ok(people);
        }

        public IActionResult Format(string id)
        {
            // ruleid: csharp-sql-injection
            var rows = _db.Users.FromSql(string.Format("SELECT * FROM Users WHERE Id = {0}", id)).ToList();
            return Ok(rows);
        }

        public IActionResult Header()
        {
            var tenant = HttpContext.Request.Headers["X-Tenant"];
            // ruleid: csharp-sql-injection
            using var cmd = new NpgsqlCommand($"SELECT * FROM t WHERE tenant = '{tenant}'", _pg);
            return Ok();
        }

        public IActionResult Parameterized(string name)
        {
            // ok: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = @name", _connection);
            cmd.Parameters.AddWithValue("@name", name);
            return Ok(cmd.ExecuteScalar());
        }

        public IActionResult Interpolated(string name)
        {
            // FromSqlInterpolated turns each hole into a parameter.
            // ok: csharp-sql-injection
            var a = _db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}").ToList();
            // FromSql with an interpolated string literal binds a FormattableString (EF Core 7+).
            // ok: csharp-sql-injection
            var b = _db.Users.FromSql($"SELECT * FROM Users WHERE Name = {name}").ToList();
            // ok: csharp-sql-injection
            _db.Database.ExecuteSqlInterpolated($"DELETE FROM Users WHERE Name = {name}");
            return Ok(a.Concat(b));
        }

        public IActionResult DapperParams(string city)
        {
            // ok: csharp-sql-injection
            var people = _connection.Query<Person>("SELECT * FROM People WHERE City = @city", new { city });
            return Ok(people);
        }

        public IActionResult Numeric(int id, string page)
        {
            var p = int.Parse(page);
            // ok: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Id = " + id + " OFFSET " + p, _connection);
            return Ok();
        }

        public IActionResult Batch(int[] ids, bool? active)
        {
            // Numbers cannot carry SQL syntax.
            // ok: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Active = " + active + " AND Id IN (" + string.Join(",", ids) + ")", _connection);
            return Ok();
        }

        public IActionResult FormValue()
        {
            var sort = Request.Form["sort"];
            // ruleid: csharp-sql-injection
            var rows = _connection.Query<Order>("SELECT * FROM Orders ORDER BY " + sort);
            return Ok(rows);
        }

        public IActionResult RawWithParams(string name)
        {
            // ok: csharp-sql-injection
            var rows = _db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = {0}", name).ToList();
            return Ok(rows);
        }

        public IActionResult Linq(string name)
        {
            // ok: csharp-sql-injection
            var rows = _db.Users.Where(u => u.Name == name).ToList();
            return Ok(rows);
        }
    }

    public class ReportService
    {
        private readonly SqlConnection _connection;

        public int Count(string table)
        {
            // Not request data here: the caller passes a table name from configuration.
            // ok: csharp-sql-injection
            using var cmd = new SqlCommand("SELECT COUNT(*) FROM " + table, _connection);
            return (int)cmd.ExecuteScalar();
        }
    }

    public class LookalikeController : ControllerBase
    {
        public IActionResult Run(string name, IMediator mediator)
        {
            // A method named Execute on an unrelated object.
            // ok: csharp-sql-injection
            mediator.Execute(name);
            return Ok();
        }
    }

    public static class OrdersApi
    {
        public static void MapOrders(this IEndpointRouteBuilder app)
        {
            app.MapGet("/orders/search", ([FromQuery] string q, AppDbContext db) =>
                // ruleid: csharp-sql-injection
                db.Orders.FromSqlRaw("SELECT * FROM Orders WHERE Note = '" + q + "'").ToList());

            app.MapGet("/orders/raw", async (HttpRequest request, SqlConnection conn) =>
            {
                var status = request.Query["status"];
                // ruleid: csharp-sql-injection
                return await conn.QueryAsync<Order>($"SELECT * FROM Orders WHERE Status = '{status}'");
            });

            app.MapGet("/orders/safe", async ([FromQuery] string q, SqlConnection conn) =>
                // ok: csharp-sql-injection
                await conn.QueryAsync<Order>("SELECT * FROM Orders WHERE Note = @q", new { q }));

            app.MapGet("/orders/by-number", ([FromQuery] int number, AppDbContext db) =>
                // ok: csharp-sql-injection
                db.Orders.FromSqlRaw("SELECT * FROM Orders WHERE Number = " + number).ToList());

            app.MapGet("/orders/{id}", GetOrder);
        }

        public static IResult GetOrder([FromRoute] string id, [FromServices] AppDbContext db)
        {
            // ruleid: csharp-sql-injection
            db.Database.ExecuteSqlRaw("UPDATE Orders SET Seen = 1 WHERE Id = '" + id + "'");
            // ok: csharp-sql-injection
            db.Database.ExecuteSqlInterpolated($"UPDATE Orders SET Seen = 1 WHERE Id = {id}");
            return Results.Ok();
        }
    }

    public class EditModel : PageModel
    {
        private readonly AppDbContext _db;

        [BindProperty]
        public string Title { get; set; }

        [BindProperty(SupportsGet = true)]
        public string Filter { get; set; }

        [BindProperty]
        public int Year { get; set; }

        public string SortColumn { get; set; } = "Title";

        public IActionResult OnPost()
        {
            // ruleid: csharp-sql-injection
            _db.Database.ExecuteSqlRaw("UPDATE Books SET Title = '" + Title + "'");
            // ruleid: csharp-sql-injection
            _db.Books.FromSqlRaw("SELECT * FROM Books WHERE Genre = '" + this.Filter + "'");
            // ok: csharp-sql-injection
            _db.Books.FromSqlRaw("SELECT * FROM Books WHERE Year = " + Year);
            // A property without a binding attribute is not request data.
            // ok: csharp-sql-injection
            _db.Books.FromSqlRaw("SELECT * FROM Books ORDER BY " + SortColumn);
            // ok: csharp-sql-injection
            _db.Books.FromSqlInterpolated($"SELECT * FROM Books WHERE Genre = {Filter}");
            return Page();
        }
    }

    public static class DriverFunctions
    {
        [FunctionName("GetDriver")]
        public static async Task<IActionResult> GetDriver(
            [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "drivers/{code}")] HttpRequest req,
            string code,
            ILogger log)
        {
            using var conn = new SqlConnection(Environment.GetEnvironmentVariable("Db"));
            // ruleid: csharp-sql-injection
            var a = await conn.QueryAsync<Driver>("SELECT * FROM Drivers WHERE Code = '" + code + "'");
            // ruleid: csharp-sql-injection
            var b = await conn.QueryAsync<Driver>("SELECT * FROM Drivers WHERE Name = '" + req.Query["name"] + "'");
            string body = await new StreamReader(req.Body).ReadToEndAsync();
            // ruleid: csharp-sql-injection
            await conn.ExecuteAsync("INSERT INTO Log VALUES ('" + body + "')");
            // ok: csharp-sql-injection
            var c = await conn.QueryAsync<Driver>("SELECT * FROM Drivers WHERE Code = @code", new { code });
            return new OkObjectResult(a);
        }

        [Function("Search")]
        public static async Task<HttpResponseData> Search(
            [HttpTrigger(AuthorizationLevel.Function, "post")] HttpRequestData req)
        {
            var term = await req.ReadAsStringAsync();
            using var conn = new SqlConnection("...");
            // ruleid: csharp-sql-injection
            using var cmd = new SqlCommand("SELECT * FROM Items WHERE Name LIKE '%" + term + "%'", conn);
            return req.CreateResponse();
        }

        // Not an HTTP function: a queue message trigger is out of scope of these sources.
        public static void Helper(string name, SqlConnection conn)
        {
            // ok: csharp-sql-injection
            conn.Execute("DELETE FROM Cache WHERE Key = '" + name + "'");
        }
    }

    public class LegacyController : ApiController
    {
        public IHttpActionResult Get()
        {
            var pairs = Request.GetQueryNameValuePairs();
            var conn = new SqlConnection("...");
            // ruleid: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM T WHERE K = '" + pairs.First().Value + "'", conn);
            return Ok();
        }
    }
}

// ---- Adversarial cases ----
public class Adv5SqlInjectionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  [HttpGet] public IActionResult Adv5Sql1(string name) {
    var q = "SELECT * FROM u WHERE n = '" + name + "'";
    // ruleid: csharp-sql-injection
    using var cmd = new SqlCommand(q, _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql2(string name) {
    // ruleid: csharp-sql-injection
    var cmd = _conn.CreateCommand(); cmd.CommandText = string.Format("SELECT * FROM u WHERE n = '{0}'", name); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql3(string name) {
    // ruleid: csharp-sql-injection
    var sql = $"SELECT * FROM u WHERE n = '{name}'"; return Ok(_db.Users.FromSqlRaw(sql).ToList()); }
  [HttpGet] public IActionResult Adv5Sql4(string name) {
    // ok: csharp-sql-injection
    return Ok(_db.Users.FromSqlInterpolated($"SELECT * FROM u WHERE n = {name}").ToList()); }
  [HttpGet] public IActionResult Adv5Sql5(string name) {
    // ok: csharp-sql-injection
    var cmd = new SqlCommand("SELECT * FROM u WHERE n = @n", _conn); cmd.Parameters.AddWithValue("@n", name); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql6(string sort) {
    if (!Allowed.Contains(sort)) return BadRequest();
    // ok: csharp-sql-injection
    var cmd = new SqlCommand("SELECT * FROM u ORDER BY " + sort, _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql7(string sort) {
    var col = sort switch { "name" => "name", "date" => "created", _ => "id" };
    // ok: csharp-sql-injection
    var cmd = new SqlCommand("SELECT * FROM u ORDER BY " + col, _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql8(string name) {
    // ruleid: csharp-sql-injection
    return Ok(_conn.Query<User>("SELECT * FROM u WHERE n = '" + name + "'")); }
  [HttpGet] public IActionResult Adv5Sql9(string name) {
    // ok: csharp-sql-injection
    return Ok(_conn.Query<User>("SELECT * FROM u WHERE n = @name", new { name })); }
  [HttpGet] public IActionResult Adv5Sql10(string name) {
    var sb = new System.Text.StringBuilder("SELECT * FROM u WHERE n = '"); sb.Append(name); sb.Append("'");
    // ruleid: csharp-sql-injection
    var cmd = new SqlCommand(sb.ToString(), _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql11(string name) {
    // ruleid: csharp-sql-injection
    _db.Database.ExecuteSqlRaw("DELETE FROM u WHERE n = '" + name + "'"); return Ok(); }
  [HttpGet] public IActionResult Adv5Sql12(string name) {
    var w = name != null ? " WHERE n = '" + name + "'" : "";
    // ruleid: csharp-sql-injection
    var cmd = new SqlCommand("SELECT * FROM u" + w, _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql13(int id) {
    // ok: csharp-sql-injection
    var cmd = new SqlCommand("SELECT * FROM u WHERE id = " + id, _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql14(string id) {
    if (!int.TryParse(id, out var n)) return BadRequest();
    // ok: csharp-sql-injection
    var cmd = new SqlCommand("SELECT * FROM u WHERE id = " + n, _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql15(string id) {
    if (!Guid.TryParse(id, out var g)) return BadRequest();
    // ok: csharp-sql-injection
    var cmd = new SqlCommand("SELECT * FROM u WHERE id = '" + g + "'", _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql16(string name) {
    // ruleid: csharp-sql-injection
    var cmd = new SqlCommand(string.Concat("SELECT * FROM u WHERE n = '", name, "'"), _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql17(string name) {
    var q = "SELECT * FROM u WHERE 1=1"; q += " AND n = '" + name + "'";
    // ruleid: csharp-sql-injection
    var cmd = new SqlCommand(q, _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql18() {
    var name = Request.Query["name"].ToString();
    // ruleid: csharp-sql-injection
    var cmd = new SqlCommand("SELECT * FROM u WHERE n = '" + name + "'", _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpPost] public IActionResult Adv5Sql19([FromBody] SearchDto dto) {
    // ruleid: csharp-sql-injection
    var cmd = new SqlCommand("SELECT * FROM u WHERE n = '" + dto.Name + "'", _conn); return Ok(cmd.ExecuteScalar()); }
  [HttpGet] public IActionResult Adv5Sql20(string name) {
    // ruleid: csharp-sql-injection
    return Ok(_db.Users.FromSqlRaw("SELECT * FROM u WHERE n = '" + name + "'").ToList()); }
  public IActionResult Adv5Al1(string sort) {
    if (!Allowed.Contains(sort)) return BadRequest();
    // ok: csharp-sql-injection
    return Ok(new SqlCommand("SELECT * FROM u ORDER BY " + sort, _conn)); }
  public IActionResult Adv5Al2(string sort) {
    if (sort == null || !Allowed.Contains(sort)) return BadRequest();
    // ok: csharp-sql-injection
    return Ok(new SqlCommand("SELECT * FROM u ORDER BY " + sort, _conn)); }
  public IActionResult Adv5Al3(string sort) {
    if (sort != null && Allowed.Contains(sort)) {
      // ok: csharp-sql-injection
      return Ok(new SqlCommand("SELECT * FROM u ORDER BY " + sort, _conn)); }
    return BadRequest(); }
  public IActionResult Adv5Al4(string sort) {
    if (Blocked.Contains(sort)) return BadRequest();
    // ruleid: csharp-sql-injection
    return Ok(new SqlCommand("SELECT * FROM u ORDER BY " + sort, _conn)); }
  public IActionResult Adv5Al5(string sort, string other) {
    if (!Allowed.Contains(other)) return BadRequest();
    // ruleid: csharp-sql-injection
    return Ok(new SqlCommand("SELECT * FROM u ORDER BY " + sort, _conn)); }
  public IActionResult Adv5Al6(string sort) {
    if (Allowed.Contains(sort, StringComparer.OrdinalIgnoreCase)) {
      // ok: csharp-sql-injection
      return Ok(new SqlCommand("SELECT * FROM u ORDER BY " + sort, _conn)); }
    return BadRequest(); }
  public IActionResult Adv5Al7(string sort) {
    if (!string.IsNullOrEmpty(sort) && !Allowed.Contains(sort)) return BadRequest();
    // ok: csharp-sql-injection
    return Ok(new SqlCommand("SELECT * FROM u ORDER BY " + sort, _conn)); }
}

// ---- Adversarial cases: stored data, link builders, static helpers ----
public class Adv5SqlInjectionBController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public IActionResult Adv5Ef1(string name) {
    // ruleid: csharp-sql-injection
    return Ok(_db.Users.FromSqlRaw("SELECT * FROM u WHERE n = '" + name + "'").ToList()); }
  public IActionResult Adv5Ef2(string name) {
    // ruleid: csharp-sql-injection
    _db.Database.ExecuteSqlRaw("DELETE FROM u WHERE n = '" + name + "'"); return Ok(); }
  public IActionResult Adv5Ef3(string id) {
    var user = _db.Users.Find(id);
    // ok: csharp-sql-injection
    return Ok(_db.Users.FromSqlRaw("SELECT * FROM u WHERE team = '" + user.Team + "'").ToList()); }
}

// ---- Statement text extended with += ----
public class LegacyCounterHandler
{
  public void Bump(HttpRequest req, SqlConnection conn) {
    var cmd = new SqlCommand();
    cmd.Connection = conn;
    foreach (var n in req.Params.Get("names").Split('-')) {
      // ruleid: csharp-sql-injection
      cmd.CommandText += "update users set hits = hits + 1 where name = '" + n + "';";
    }
    cmd.ExecuteNonQuery();
  }
  public void BumpBound(HttpRequest req, SqlConnection conn) {
    var cmd = new SqlCommand();
    cmd.Connection = conn;
    // ok: csharp-sql-injection
    cmd.CommandText += "update users set hits = hits + 1 where name = @name;";
    cmd.Parameters.AddWithValue("@name", req.Params.Get("name"));
    cmd.ExecuteNonQuery();
  }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
namespace CrossMethodSamples
{
    public class SqlInjectionFlowController : Controller
    {
        private readonly ISqlInjectionService _sqlInjectionService;

        // The request value is handed to a private method of the controller.
        public IActionResult ViaPrivateMethod(string input)
        {
            RunPrivate(input);
            return Ok();
        }

        private void RunPrivate(string value)
        {
            // ruleid: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + value + "'", _connection);
        }

        // The request value is handed to an injected service, declared by its interface.
        public IActionResult ViaService(string input)
        {
            _sqlInjectionService.Apply(input);
            return Ok();
        }

        // Two calls deep: controller -> service -> static helper.
        public IActionResult ViaTwoCalls(string input)
        {
            _sqlInjectionService.Forward(input);
            return Ok();
        }

        // A helper that returns its argument keeps the taint.
        public IActionResult ViaIdentity(string input)
        {
            var same = Unchanged(input);
            // ruleid: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + same + "'", _connection);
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
            // ok: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + constant + "'", _connection);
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
            // ok: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + number + "'", _connection);
        }

        // The record the service looked up is stored data, but the flow into the
        // lookup itself is followed.
        public IActionResult ViaLookup(string input)
        {
            var record = _sqlInjectionService.FindRecord(input);
            // ok: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + record.Name + "'", _connection);
            return Ok();
        }
    }

    public interface ISqlInjectionService
    {
        void Apply(string value);
        void Forward(string value);
        Record FindRecord(string key);
    }

    public class SqlInjectionService : ISqlInjectionService
    {
        public void Apply(string value)
        {
            // ruleid: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + value + "'", _connection);
        }

        public void Forward(string value)
        {
            SqlInjectionHelper.Run(value);
        }

        public Record FindRecord(string key)
        {
            // ruleid: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + key + "'", _connection);
            return new Record();
        }
    }

    public static class SqlInjectionHelper
    {
        public static void Run(string value)
        {
            // ruleid: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + value + "'", _connection);
        }
    }
}

// Known limits of the cross-method analysis (Opengrep 2.1.0).
namespace CrossMethodLimits
{
    public class LimitsController : Controller
    {
        private readonly SqlConnection _connection;

        // An extension method called on the request value is not followed.
        public IActionResult ViaExtension(string input)
        {
            input.RunAsQuery(_connection);
            return Ok();
        }

        // The body of a property accessor is not analysed.
        public string Current
        {
            get
            {
                var id = Request.Query["id"];
                // todoruleid: csharp-sql-injection
                var cmd = new SqlCommand("SELECT Name FROM Users WHERE Id = " + id, _connection);
                return (string)cmd.ExecuteScalar();
            }
        }
    }

    public static class QueryExtensions
    {
        public static void RunAsQuery(this string value, SqlConnection connection)
        {
            // todoruleid: csharp-sql-injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + value + "'", connection);
        }
    }
}

// --- Sinks written with an object initializer: new T(args) { Property = value } ---
public class ObjectInitializerController : Controller
{
    private readonly SqlConnection _connection;

    public IActionResult Find(string name)
    {
        // ruleid: csharp-sql-injection
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", _connection) { CommandTimeout = 30 };
        // ok: csharp-sql-injection
        var safe = new SqlCommand("SELECT * FROM Users WHERE Name = @name", _connection) { CommandTimeout = 30 };
        safe.Parameters.AddWithValue("@name", name);
        return Ok();
    }
}

// --- Values that travel through a builder, a collection or a one-line helper ---
public class PropagationShapesController : Controller
{
    private readonly SqlConnection _connection;

    public IActionResult AppendLine(string name)
    {
        var sb = new StringBuilder();
        sb.AppendLine("SELECT * FROM Users WHERE Name = '" + name + "'");
        // ruleid: csharp-sql-injection
        new SqlCommand(sb.ToString(), _connection).ExecuteReader();
        var fixedSb = new StringBuilder();
        fixedSb.AppendLine("SELECT * FROM Users WHERE Name = @name");
        // ok: csharp-sql-injection
        new SqlCommand(fixedSb.ToString(), _connection).ExecuteReader();
        return Ok();
    }

    public IActionResult AppendChain(string name)
    {
        var sb = new StringBuilder();
        sb.Append("SELECT * FROM Users WHERE Name = '").Append(name).Append("'");
        // ruleid: csharp-sql-injection
        new SqlCommand(sb.ToString(), _connection).ExecuteReader();
        var fixedSb = new StringBuilder();
        fixedSb.Append("SELECT * FROM Users ").Append("WHERE Name = @name");
        // ok: csharp-sql-injection
        new SqlCommand(fixedSb.ToString(), _connection).ExecuteReader();
        return Ok();
    }

    public IActionResult LinkedListAndQueue(string name)
    {
        var list = new LinkedList<string>();
        list.AddLast(name);
        // ruleid: csharp-sql-injection
        new SqlCommand("SELECT * FROM Users WHERE Name = '" + list.Last.Value + "'", _connection).ExecuteReader();
        var constants = new LinkedList<string>();
        constants.AddLast("admin");
        // ok: csharp-sql-injection
        new SqlCommand("SELECT * FROM Users WHERE Name = '" + constants.Last.Value + "'", _connection).ExecuteReader();
        return Ok();
    }

    public IActionResult DictionaryTryGetValue(string name)
    {
        var values = new Dictionary<string, string>();
        values.TryAdd("name", name);
        values.TryGetValue("name", out var found);
        // ruleid: csharp-sql-injection
        new SqlCommand("SELECT * FROM Users WHERE Name = '" + found + "'", _connection).ExecuteReader();
        return Ok();
    }

    public IActionResult ExpressionBodiedHelper(string name)
    {
        // ruleid: csharp-sql-injection
        new SqlCommand(ByName(name), _connection).ExecuteReader();
        // ok: csharp-sql-injection
        new SqlCommand(ByFixedName(name), _connection).ExecuteReader();
        // ok: csharp-sql-injection
        new SqlCommand("SELECT * FROM Users WHERE Id = " + ParseId(name), _connection).ExecuteReader();
        // ok: csharp-sql-injection
        new SqlCommand(BlockConstant(name), _connection).ExecuteReader();
        return Ok();
    }

    private string ByName(string name) => "SELECT * FROM Users WHERE Name = '" + name + "'";

    private string ByFixedName(string name) => "SELECT * FROM Users WHERE Name = @name";

    private int ParseId(string id) => int.Parse(id);

    private string BlockConstant(string name)
    {
        return "SELECT * FROM Users WHERE Name = @name";
    }
}

public class QueueAndJoinController : Controller
{
    private readonly SqlConnection _connection;

    public IActionResult Queue(string name)
    {
        var pending = new Queue<string>();
        pending.Enqueue(name);
        // ruleid: csharp-sql-injection
        new SqlCommand("SELECT * FROM Users WHERE Name = '" + pending.Dequeue() + "'", _connection).ExecuteReader();
        return Ok();
    }

    public IActionResult Join(string[] names)
    {
        var sb = new StringBuilder("SELECT * FROM Users WHERE Name IN (");
        sb.AppendJoin(",", names);
        // ruleid: csharp-sql-injection
        new SqlCommand(sb.ToString() + ")", _connection).ExecuteReader();
        var fixedSb = new StringBuilder("SELECT * FROM Users WHERE Name IN (");
        fixedSb.AppendJoin(",", new[] { "@a", "@b" });
        // ok: csharp-sql-injection
        new SqlCommand(fixedSb.ToString() + ")", _connection).ExecuteReader();
        return Ok();
    }
}
