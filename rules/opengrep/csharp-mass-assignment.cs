// Annotated test file for csharp-mass-assignment. Deliberately vulnerable: do not run.
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Samples
{
    public class UsersController : Controller
    {
        private readonly AppDbContext _db;

        [HttpPost]
        public async Task<IActionResult> Edit(int id)
        {
            var user = await _db.Users.FindAsync(id);
            // ruleid: csharp-mass-assignment
            if (await TryUpdateModelAsync(user))
            {
                await _db.SaveChangesAsync();
            }
            return RedirectToAction("Index");
        }

        [HttpPost]
        public async Task<IActionResult> EditPrefixed(int id)
        {
            var account = await _db.Accounts.FindAsync(id);
            // ruleid: csharp-mass-assignment
            await TryUpdateModelAsync<Account>(account, "account");
            await _db.SaveChangesAsync();
            return Ok();
        }

        [HttpPost]
        public async Task<IActionResult> EditAllowed(int id)
        {
            var user = await _db.Users.FindAsync(id);
            // ok: csharp-mass-assignment
            await TryUpdateModelAsync(user, "", u => u.DisplayName, u => u.Email);
            await _db.SaveChangesAsync();
            return Ok();
        }

        [HttpPost]
        public async Task<IActionResult> EditViewModel()
        {
            var model = new ProfileViewModel();
            // A view model holds only the editable fields.
            // ok: csharp-mass-assignment
            await TryUpdateModelAsync(model);
            return View(model);
        }

        [HttpPost]
        public async Task<IActionResult> EditInput(ProfileInput input)
        {
            // ok: csharp-mass-assignment
            await TryUpdateModelAsync(input);
            return View(input);
        }
    }

    public class LegacyController : System.Web.Mvc.Controller
    {
        public System.Web.Mvc.ActionResult Save(int id)
        {
            var product = _repo.Get(id);
            // ruleid: csharp-mass-assignment
            TryUpdateModel(product);
            // ok: csharp-mass-assignment
            TryUpdateModel(product, "", new[] { "Name", "Description" });
            return View();
        }
    }

    public class Driver
    {
        public async Task Update(IUpdateModel updater, PartViewModel part)
        {
            // An unrelated IUpdateModel receiver bound to a view model.
            // ok: csharp-mass-assignment
            await updater.TryUpdateModelAsync(part, "Part");
        }
    }

    public sealed class ReplayUpdater : IUpdateModel
    {
        public Task<bool> TryUpdateModelAsync<TModel>(TModel model)
            // A wrapper that implements the updater interface, not a controller action.
            // ok: csharp-mass-assignment
            => TryUpdateModelAsync(model, string.Empty);
    }
}

// ---- Adversarial cases ----
public class Adv5MassAssignmentController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  public async Task<IActionResult> Adv5Ma1(int id) {
    var user = await _db.Users.FindAsync(id);
    // ruleid: csharp-mass-assignment
    await TryUpdateModelAsync(user); return Ok(); }
  public async Task<IActionResult> Adv5Ma2(int id) {
    var user = await _db.Users.FindAsync(id);
    // ok: csharp-mass-assignment
    await TryUpdateModelAsync(user, "", u => u.Name, u => u.Email); return Ok(); }
  public async Task<IActionResult> Adv5Ma3() {
    var vm = new ProfileViewModel();
    // ok: csharp-mass-assignment
    await TryUpdateModelAsync(vm); return Ok(); }
}
