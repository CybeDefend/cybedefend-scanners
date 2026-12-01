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
}
