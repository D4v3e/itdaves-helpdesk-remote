using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Helpdesk;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

if(args is ["--receiver-visit"] && OperatingSystem.IsWindows())
{
    try { await ReceiverVisit.RunAsync(); }
    catch(Exception e) {
        VisitPair.Status("Receiver stopped · "+e.GetType().Name);
        Environment.ExitCode=1;
    }
    return;
}
if (args is ["--check-site"])
{
    var check=PilotSite.Load();
    var host=WebApplication.CreateSlimBuilder();
    host.Configuration.Sources.Clear();
    host.Logging.ClearProviders();
    host.WebHost.ConfigureKestrel(k=>k.Listen(check.Local,48733,endpoint=>endpoint.UseHttps(check.Certificate)));
    await using var probe=host.Build();
    probe.MapGet("/health", (HttpContext ctx) =>
        ctx.Request.IsHttps && ctx.Request.Host.Value == new Uri(PilotSite.Origin).Authority &&
        check.Allowed(ctx.Connection.RemoteIpAddress,ctx.Request.Path)
            ? Results.Ok(new {status="ready"}) : Results.StatusCode(403));
    await probe.StartAsync();
    Console.WriteLine("Health check ready");
    await Task.Delay(TimeSpan.FromSeconds(40));
    await probe.StopAsync();
    return;
}
if (Console.IsOutputRedirected || Console.IsInputRedirected) return;
var site = args switch {
    ["--private-lab"] => PilotSite.Load(),
    ["--account-visit"] => PilotSite.Load() with { Pair = VisitPair.Load("viewer") },
    [] => null,
    _ => throw new InvalidOperationException("Unknown launch mode")
};
var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
    "ITDave", site is null ? "Accounts-Lab" : "Accounts-Private-Pilot");
Directory.CreateDirectory(folder);
if(site?.Pair!=null && !File.Exists(Path.Combine(folder,"accounts.db")))
    throw new InvalidOperationException("Existing private account required");
if(site?.Pair is {} testPair)
{
    if(site.Binding==null || testPair.Leaf!=site.Certificate.GetCertHashString(HashAlgorithmName.SHA256))
        throw new InvalidOperationException("Check the approved site and computer");
    testPair.VerifyFolder();
}
var pass = RandomNumberGenerator.GetHexString(32);
await using var app = Portal.Create(Path.Combine(folder, "accounts.db"), pass, site is null ? 48732 : 48733, site);
await app.StartAsync();
if (site?.Pair!=null) VisitPair.Status("Private account site ready");
Console.Title = "IT Dave's Helpdesk | Private sign-in";
var url=site is null ? "http://localhost:48732/" : PilotSite.Origin+"/";
Console.WriteLine("IT Dave's Helpdesk   |   Private account pilot\nOpen "+url+" on this PC.");
using (var scope = app.Services.CreateScope())
{
    if (!await scope.ServiceProvider.GetRequiredService<AccountDb>().Users.AnyAsync())
    {
        Console.WriteLine("Private first setup code   " + pass);
        Console.WriteLine("Expires in ten minutes. Enter it only in the local setup page.");
    }
}
Console.WriteLine("Leave this window open while testing. Close it to stop the private pilot.");
if (site != null)
{
    try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url){UseShellExecute=true}); }
    catch (System.ComponentModel.Win32Exception) { Console.WriteLine("Open the private address above in Edge."); }
}
await app.WaitForShutdownAsync();

public sealed record FirstRun(string Code);
public sealed record Change(string Receiver, long Generation, bool Enable);
public sealed record Proof(string Data);
public sealed record Attempt(string State, bool Creating, DateTime Until);

public static class Portal
{
    public static WebApplication Create(string path, string firstCode, int port, PilotSite? site = null)
    {
        var origin = site == null ? "http://localhost:" + port : PilotSite.Origin;
        var authority = new Uri(origin).Authority;
        var codeHash = SHA256.HashData(Encoding.UTF8.GetBytes(firstCode));
        var inviteExpires = DateTime.UtcNow.AddMinutes(10);
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            ApplicationName = typeof(Portal).Assembly.GetName().Name,
            ContentRootPath = AppContext.BaseDirectory
        });
        builder.Configuration.Sources.Clear();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = 32768;
            if(site==null) k.ListenLocalhost(port);
            else k.Listen(site.Local,48733, endpoint => endpoint.UseHttps(site.Certificate));
        });
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        builder.Services.AddDbContext<AccountDb>(o => o.UseSqlite(
            new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = path, ForeignKeys = true }.ToString()));
        if (site != null) builder.Services.AddSingleton(site);
        builder.Services.AddScoped<Access>();
        builder.Services.AddIdentityCore<IdentityUser>(o => o.Stores.SchemaVersion = IdentitySchemaVersions.Version3)
            .AddEntityFrameworkStores<AccountDb>().AddSignInManager();
        builder.Services.Configure<IdentityPasskeyOptions>(o =>
        {
            o.ServerDomain = new Uri(origin).Host;
            o.UserVerificationRequirement = "required";
            o.ResidentKeyRequirement = "required";
            o.ValidateOrigin = context => ValueTask.FromResult(context.Origin == origin && !context.CrossOrigin);
        });
        builder.Services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = 429;
            foreach(var policy in new[]{"actions","receiver"})
                o.AddFixedWindowLimiter(policy, l =>
            {
                l.PermitLimit = 45;
                l.Window = TimeSpan.FromMinutes(1);
                l.QueueLimit = 0;
            });
        });
        var app = builder.Build();
        using (var scope = app.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AccountDb>();
            db.Database.EnsureCreated();
        }

        var gate = new SemaphoreSlim(1,1);
        var attempts = new Dictionary<string, Attempt>();
        var sessions = new Dictionary<string, (string Account, DateTime Until)>();
        static string Digest(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
        static string? Handle(HttpContext c,string name) =>
            c.Request.Cookies[name] is {Length:64} raw ? Digest(raw) : null;
        static string SetHandle(HttpContext c,string name)
        {
            var value = RandomNumberGenerator.GetHexString(64);
            c.Response.Cookies.Append(name,value,new CookieOptions {
                Path="/", HttpOnly=true, SameSite=SameSiteMode.Strict, IsEssential=true, Secure=true
            });
            return Digest(value);
        }
        const string Ticket = "__Host-itd-auth";
        const string Session = "__Host-itd-session";
        string? SignedIn(HttpContext c) => Handle(c,Session) is string id &&
            sessions.TryGetValue(id,out var s) && s.Until > DateTime.UtcNow ? s.Account : null;
        var visits=site?.Pair is {} pair && site.Binding is {} computer
            ? new VisitController(pair,computer,gate,app.Services.GetRequiredService<IServiceScopeFactory>(),
                session => sessions.TryGetValue(session,out var active) && active.Until>DateTime.UtcNow
                    ? active.Account : null, app.Lifetime.ApplicationStopping)
            : null;
        void OpenSession(HttpContext c,string account)
        {
            if(Handle(c,Session) is string old) sessions.Remove(old);
            sessions[SetHandle(c,Session)] = (account, DateTime.UtcNow.AddMinutes(15));
        }
        void Begin(HttpContext c, string state, bool creating)
        {
            if (Handle(c,Ticket) is string old) attempts.Remove(old);
            attempts[SetHandle(c,Ticket)] = new(state,creating,DateTime.UtcNow.AddMinutes(2));
        }

        app.Use(async (c,next) =>
        {
            var headers = c.Response.Headers;
            headers.CacheControl = "no-store";
            headers["X-Content-Type-Options"] = "nosniff";
            headers["Referrer-Policy"] = "no-referrer";
            headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
            if (c.Request.Host.Value != authority ||
                (site!=null && (!c.Request.IsHttps || !site.Allowed(c.Connection.RemoteIpAddress, c.Request.Path))) ||
                (c.Request.Method != "GET" && (c.Request.Method != "POST" ||
                  c.Request.Headers.Origin != origin || c.Request.Headers["X-Helpdesk"] != "1" ||
                  !c.Request.HasJsonContentType())))
            {
                c.Response.StatusCode = 403;
                return;
            }
            await next(c);
        });
        app.MapGet("/health",()=>Results.Ok(new { status = "ready" }));
        app.UseDefaultFiles();
        app.UseStaticFiles();
        app.UseRateLimiter();
        if (site?.Binding is { } binding)
        {
            var enrolment = new Enrolment(binding, TimeProvider.System);
            var device = app.MapGroup("/receiver").RequireRateLimiting("receiver");
            device.AddEndpointFilter(async (ctx, next) =>
            {
                var c = ctx.HttpContext;
                if (!site.Receiver.Equals(c.Connection.RemoteIpAddress) ||
                    c.Request.Headers.ContainsKey("Cookie") || c.Request.Headers.ContainsKey("Authorization"))
                    return Results.StatusCode(403);
                return await next(ctx);
            });
            device.MapPost("/begin", async (AccountDb db) =>
                await enrolment.BeginAsync(db) is byte[] nonce
                    ? Results.Ok(new { nonce }) : Results.Conflict());
            device.MapPost("/enrol", async (EnrolmentProof proof, AccountDb db) =>
                await enrolment.CompleteAsync(db, proof) ? Results.NoContent() : Results.Unauthorized());
            if(visits!=null)
                device.MapPost("/visit", (VisitProof proof,Access access,AccountDb db) =>
                    visits.RedeemAsync(proof,access,db));
        }
        var api = app.MapGroup("/account").RequireRateLimiting("actions");
        api.AddEndpointFilter(async (ctx,next) =>
        {
            await gate.WaitAsync(ctx.HttpContext.RequestAborted);
            try
            {
                var now=DateTime.UtcNow;
                foreach(var key in attempts.Where(a=>a.Value.Until<=now).Select(a=>a.Key).ToArray()) attempts.Remove(key);
                foreach(var key in sessions.Where(a=>a.Value.Until<=now).Select(a=>a.Key).ToArray()) sessions.Remove(key);
                return await next(ctx);
            }
            finally {gate.Release();}
        });

        api.MapGet("/me",async (HttpContext c, AccountDb db, Access access) =>
        {
            var account = SignedIn(c);
            if (account is null) return Results.Ok(new { signIn = await db.Users.AnyAsync() });
            var name = await db.Users.Where(x=>x.Id==account).Select(x=>x.UserName).SingleOrDefaultAsync();
            if(name is null) return Results.Unauthorized();
            var devices = await access.ForOwner(account).OrderBy(a=>a.Label)
                .Select(a=>new{a.Label,a.Receiver,a.Enabled,a.Generation}).ToListAsync();
            var events = await db.History.Where(a=>a.Account==account).OrderByDescending(a=>a.Id)
                .Take(10).Select(a=>new{a.Action,a.At}).ToListAsync();
            return Results.Ok(new { name, devices, events, canVisit=visits!=null,
                visit=visits?.Status(account) });
        });

        api.MapPost("/setup", async (FirstRun form, HttpContext c, AccountDb db, IPasskeyHandler<IdentityUser> handler) =>
        {
            if (DateTime.UtcNow >= inviteExpires || form.Code is not { Length:32 } ||
                !CryptographicOperations.FixedTimeEquals(codeHash,SHA256.HashData(Encoding.UTF8.GetBytes(form.Code))) ||
                await db.Users.AnyAsync()) return Results.Unauthorized();
            var request = await handler.MakeCreationOptionsAsync(new PasskeyUserEntity
            {
                Id = Guid.NewGuid().ToString("N"), Name = "Dave", DisplayName = "Dave · IT Dave's Helpdesk"
            },c);
            if(string.IsNullOrEmpty(request.AttestationState))return Results.Unauthorized();
            Begin(c,request.AttestationState,true);
            return Results.Content(request.CreationOptionsJson,"application/json");
        });
        api.MapPost("/signin", async (HttpContext c, AccountDb db, IPasskeyHandler<IdentityUser> handler) =>
        {
            var user=await db.Users.SingleOrDefaultAsync();
            if(user is null) return Results.Unauthorized();
            var request=await handler.MakeRequestOptionsAsync(user,c);
            if(string.IsNullOrEmpty(request.AssertionState))return Results.Unauthorized();
            Begin(c,request.AssertionState,false);
            return Results.Content(request.RequestOptionsJson,"application/json");
        });
        api.MapPost("/verify", async (Proof input,HttpContext c, AccountDb db,
            IPasskeyHandler<IdentityUser> handler,UserManager<IdentityUser> users) =>
        {
            if(Handle(c,Ticket) is not string handle || !attempts.Remove(handle,out var attempt)
                || attempt.Until<=DateTime.UtcNow || string.IsNullOrWhiteSpace(input.Data)) return Results.Unauthorized();
            IdentityUser owner;
            await using var tx=await db.Database.BeginTransactionAsync();
            try
            {
                if(attempt.Creating)
                {
                    if(DateTime.UtcNow >= inviteExpires || await db.Users.AnyAsync())return Results.Unauthorized();
                    var proof=await handler.PerformAttestationAsync(new()
                        {HttpContext=c,CredentialJson=input.Data,AttestationState=attempt.State});
                    if(!proof.Succeeded || !proof.Passkey.IsUserVerified) return Results.Unauthorized();
                    owner=new IdentityUser(proof.UserEntity.Name){Id=proof.UserEntity.Id};
                    if(!(await users.CreateAsync(owner)).Succeeded ||
                       !(await users.AddOrUpdatePasskeyAsync(owner,proof.Passkey)).Succeeded) return Results.Unauthorized();
                }
                else
                {
                    var proof=await handler.PerformAssertionAsync(new()
                        {HttpContext=c,CredentialJson=input.Data,AssertionState=attempt.State});
                    if(!proof.Succeeded || !proof.Passkey.IsUserVerified ||
                       !(await users.AddOrUpdatePasskeyAsync(proof.User,proof.Passkey)).Succeeded) return Results.Unauthorized();
                    owner=proof.User;
                }
            }
            catch(Exception e) when (e is JsonException or PasskeyException or FormatException or ArgumentException or CryptographicException)
            {return Results.Unauthorized();}
            db.History.Add(new(){Account=owner.Id,Action=attempt.Creating?"Passkey registered":"Signed in"});
            await db.SaveChangesAsync();
            await tx.CommitAsync();
            OpenSession(c,owner.Id);
            return Results.NoContent();
        });
        api.MapPost("/grant",async (HttpContext c,Change form, Access access) =>
        {
            if(SignedIn(c) is not string id)return Results.Unauthorized();
            if(form.Receiver is not { Length:64 } || !form.Receiver.All(char.IsAsciiHexDigit))return Results.BadRequest();
            if(!await access.ChangeAsync(id,form.Receiver,form.Generation,form.Enable))return Results.Conflict();
            if(!form.Enable) visits?.Stop(id);
            return Results.NoContent();
        });
        if(visits!=null)
        {
            api.MapPost("/visit", async (HttpContext c,Change form,Access access,AccountDb db) =>
            {
                if(SignedIn(c) is not string id || Handle(c,Session) is not string session)
                    return Results.Unauthorized();
                return await visits.StartAsync(db,access,id,session,form)
                    ? Results.Accepted() : Results.Conflict();
            });
            api.MapPost("/end", (HttpContext c) =>
            {
                if(SignedIn(c) is not string id) return Results.Unauthorized();
                visits.Stop(id);
                return Results.NoContent();
            });
        }
        api.MapPost("/signout", async (HttpContext c,AccountDb db) =>
        {
            if(Handle(c,Session) is string h && sessions.Remove(h,out var s))
            {
                visits?.SignOut(h);
                db.History.Add(new(){Account=s.Account,Action="Signed out"});
                await db.SaveChangesAsync();
            }
            if(Handle(c,Ticket) is string t)attempts.Remove(t);
            return Results.NoContent();
        });
        return app;
    }
}
