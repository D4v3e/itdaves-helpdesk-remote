using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Helpdesk;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

int count=0;
void Check(bool ok,string label)
{
    if(!ok) throw new InvalidOperationException("Failed "+label);
    Console.WriteLine("OK "+label);
    count++;
}
const string origin="http://localhost:48739";
using var deviceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var publicKey = deviceKey.ExportParameters(false).Q;
byte[] point = [4, ..publicKey.X!, ..publicKey.Y!];
var target = Convert.ToHexString(SHA256.HashData(point));
var binding = new ReceiverBinding("Lab workstation", target);
binding.Validate();
var clock = new PilotClock();
var device = new Enrolment(binding, clock);
async Task<EnrolmentProof> Answer(AccountDb db)
{
    var challenge = await device.BeginAsync(db) ?? throw new Exception("No registered owner");
    byte[] message = [..Encoding.ASCII.GetBytes("ITD enrol v1\n" + PilotSite.Origin + "\n"), ..challenge];
    return new(point, deviceKey.SignData(message, HashAlgorithmName.SHA256));
}
if(args is ["--ui",var fixturePath])
{
    if(!Console.IsOutputRedirected || !Console.IsInputRedirected ||
        !Path.GetFullPath(fixturePath).StartsWith(Path.GetTempPath()+"itd-browser-",StringComparison.OrdinalIgnoreCase)
        || Directory.EnumerateFileSystemEntries(fixturePath).Any())return;
    var invite=RandomNumberGenerator.GetHexString(32);
    await using var ui=Portal.Create(Path.Combine(fixturePath,"fixture.db"),invite,48739);
    await ui.StartAsync();
    Console.WriteLine(invite);
    if(Console.ReadLine()=="computer")
    {
        using var scope = ui.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AccountDb>();
        if(!await device.CompleteAsync(db, await Answer(db))) throw new Exception("Registration failed");
        Console.WriteLine("verified");
        Console.ReadLine();
    }
    await ui.StopAsync();
    return;
}
var scratch=Directory.CreateTempSubdirectory("itd-account-check-");
var path=Path.Combine(scratch.FullName,"scratch.db");
var code=RandomNumberGenerator.GetHexString(32);
using var auth=new Authenticator();
Dictionary<string,string> cookies=[];
using var http=new HttpClient(new HttpClientHandler{UseCookies=false,UseProxy=false}){BaseAddress=new Uri(origin)};
async Task<string> Send(string route,object? body=null,int status=204,string from=origin)
{
    using var r=new HttpRequestMessage(body==null?HttpMethod.Get:HttpMethod.Post,"/account/"+route);
    r.Headers.Add("Origin",from);
    r.Headers.Add("X-Helpdesk","1");
    if(body!=null)r.Content=JsonContent.Create(body);
    if(cookies.Count>0)r.Headers.Add("Cookie",string.Join("; ",cookies.Select(p=>p.Key+"="+p.Value)));
    using var response=await http.SendAsync(r);
    if(response.Headers.TryGetValues("Set-Cookie",out var values))
    {
        foreach(var v in values)
        {
            var kv=v.Split(';')[0].Split('=',2);
            if(!v.Contains("secure",StringComparison.OrdinalIgnoreCase) || !v.Contains("httponly",StringComparison.OrdinalIgnoreCase) ||
                !v.Contains("samesite=strict",StringComparison.OrdinalIgnoreCase)) throw new Exception("unsafe cookie");
            cookies[kv[0]]=kv[1];
        }
    }
    Check((int)response.StatusCode==status,route+" expected "+status+" received "+(int)response.StatusCode);
    return await response.Content.ReadAsStringAsync();
}
async Task<JsonElement> SignIn()=>JsonDocument.Parse(await Send("signin",new{},200)).RootElement;
try
{
    await using(var app=Portal.Create(path,code,48739))
    {
        await app.StartAsync();
        Check(await Send("me",null,200)=="{\"signIn\":false}","fresh account");
        await Send("setup",new FirstRun(code),403,"https://other.invalid");
        await Send("setup",new FirstRun("wrong-code"),401);
        var setup=JsonDocument.Parse(await Send("setup",new FirstRun(code),200)).RootElement;
        var enrollment=auth.Register(setup,origin);
        await Send("verify",enrollment);
        await Send("verify",enrollment,401);
        await Send("setup",new FirstRun(code),401);
        Check((await Send("me",null,200)).Contains("\"name\":\"Dave\""),"signed-in owner");
        var change=new Change(target,0,true);
        await Send("grant",change,409);
        using var scope=app.Services.CreateScope();
        var db=scope.ServiceProvider.GetRequiredService<AccountDb>();
        var access=scope.ServiceProvider.GetRequiredService<Access>();
        var id=(await db.Users.SingleAsync()).Id;
        var expired = await Answer(db);
        clock.Advance(61);
        Check(!await device.CompleteAsync(db,expired),"expired enrolment refused");
        var invalid = await Answer(db);
        invalid.Signature[0] ^= 1;
        Check(!await device.CompleteAsync(db,invalid),"wrong signature refused");
        var wrong = await Answer(db);
        byte[] otherPoint = [..point];
        otherPoint[1] ^= 1;
        Check(!await device.CompleteAsync(db,wrong with { PublicPoint = otherPoint }),"wrong computer refused");
        var replaced = await Answer(db);
        await Answer(db);
        Check(!await device.CompleteAsync(db,replaced),"superseded request refused");
        Check(!await db.Assignments.AnyAsync(),"no assignment on failed proof");
        var signed = await Answer(db);
        Check(await device.CompleteAsync(db,signed),"pinned receiver verified");
        Check(!await device.CompleteAsync(db,signed),"used proof refused");
        Check(!await access.PermittedAsync(id,target,0),"no default grant");
        await Send("grant",change);
        Check(await access.PermittedAsync(id,target,1),"approved pair");
        var viewer = System.Net.IPAddress.Loopback;
        var receiver = System.Net.IPAddress.Parse("127.0.0.2");
        using var testCert = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=fixture.invalid", deviceKey, HashAlgorithmName.SHA256).CreateSelfSigned(
                DateTimeOffset.UtcNow.AddMinutes(-1),DateTimeOffset.UtcNow.AddMinutes(5));
        var pilot = new PilotSite(viewer,receiver,testCert,binding);
        var pair = new VisitPair("1111111111","122222222","fixture","viewer","192.0.2.1","fixture",new());
        Check(VisitPair.ValidId(pair.Viewer) && VisitPair.ValidId(pair.Receiver)
            && !VisitPair.ValidId("012345678") && !VisitPair.ValidId("123456/r")
            && !VisitPair.ValidId("1234567890123") && !VisitPair.ValidId("12345"),
            "installed and trial IDs accepted, malformed IDs rejected");
        var livePilot=pilot with { Pair=pair };
        Check(livePilot.Allowed(receiver,"/receiver/visit") && !livePilot.Allowed(viewer,"/receiver/visit")
            && !pilot.Allowed(receiver,"/receiver/visit"), "only the bound receiver can redeem on the visit site");
        var nonce=RandomNumberGenerator.GetHexString(48);
        VisitProof SignVisit(int sequence) => new(nonce,sequence,point,deviceKey.SignData(
            VisitProof.Message(pair,nonce,sequence),HashAlgorithmName.SHA256));
        using var visit=new Visit(id,"fixture",target,1,clock);
        Check(await visit.AllowedAsync(access,id) && !await visit.AllowedAsync(access,"other")
            && !await visit.AllowedAsync(access,null),"named passkey session and current grant required");
        var offer=visit.Offer(nonce);
        Check(offer is {Length:32} && visit.Offer(nonce)==null,"one launch per challenge");
        var request=SignVisit(0);
        using(var bounded=new Visit(id,"fixture",target,1,new PilotClock()))
        {
            Check(bounded.Offer(nonce)!=null && !SignVisit(451).Verified(pair,binding)
                && SignVisit(450).Verified(pair,binding), "bounded installed renewal counter");
        }
        var longClock = new PilotClock();
        using(var longVisit = new Visit(id,"fixture",target,1,longClock))
        {
            longVisit.Offer(nonce);
            bool valid=true;
            for(int i=0;i<450;i++)
            {
                valid &= longVisit.Redeem(SignVisit(i),pair,binding)!=null;
                longClock.Advance(2);
            }
            Check(valid && !longVisit.Live && longVisit.Redeem(SignVisit(450),pair,binding)==null,
                "renewals allow visits beyond the previous three-minute test and stop at sign-in expiry");
        }
        Check(visit.Redeem(request with {Challenge=new string('Z',48)},pair,binding)==null &&
            visit.Redeem(request,pair with {Viewer="1333333333"},binding)==null &&
            visit.Redeem(request with {Signature=new byte[64]},pair,binding)==null &&
            visit.Redeem(SignVisit(1),pair,binding)==null,"wrong challenge, other pair, wrong proof and renewal before admission refused");
        var delivered=visit.Redeem(request,pair,binding);
        Check(delivered!=null && CryptographicOperations.FixedTimeEquals(offer!,delivered)
            && visit.Redeem(request,pair,binding)==null,"both authorised roles get matching one-use verifiers");
        Check(visit.Redeem(SignVisit(1),pair,binding)?.Length==0
            && visit.Redeem(SignVisit(1),pair,binding)==null,"no verifier on renewal and no replay");
        using var expiredVisit=new Visit(id,"fixture",target,1,clock);
        expiredVisit.Offer(nonce);
        clock.Advance(4);
        Check(visit.Redeem(SignVisit(2),pair,binding)?.Length==0,"active receiver renewal");
        clock.Advance(5);
        Check(expiredVisit.Redeem(request,pair,binding)==null,"stale office request refused");
        Check(pilot.Allowed(receiver,"/receiver/begin") && pilot.Allowed(receiver,"/receiver/enrol")
            && !pilot.Allowed(receiver,"/account/grant") && !pilot.Allowed(viewer,"/receiver/enrol")
            && !pilot.Allowed(System.Net.IPAddress.Parse("127.0.0.3"),"/receiver/begin"),"separate endpoint roles");
        Check(await new Access(db,pilot).PermittedAsync(id,target,1)
            && !await new Access(db,pilot with { Binding=null }).PermittedAsync(id,target,1)
            && !await new Access(db,pilot with { Binding=binding with { Label="Other" } }).PermittedAsync(id,target,1),
            "unconfigured or changed binding invalidates access");
        Check(!await access.PermittedAsync("other",target,1),"other account refused");
        Check(!await access.PermittedAsync(id,new string('F',64),1),"other target refused");
        await Send("grant",change,409);
        await Send("signout",new{});
        await Send("grant",new Change(target,1,false),401);
        await Send("verify",auth.Assert(await SignIn(),"https://other.invalid"),401);
        await Send("verify",auth.Assert(await SignIn(),origin,false),401);
        var proof=auth.Assert(await SignIn(),origin);
        await Send("verify",proof);
        await Send("verify",proof,401);
        await Send("grant",new Change(target,1,false));
        Check(!await visit.AllowedAsync(access,id),"active visit loses permission after revoke");
        Check(!await access.PermittedAsync(id,target,1),"old grant refused");
        await Send("grant",new Change(target,2,true));
        Check(!await visit.AllowedAsync(access,id),"regrant cannot revive the previous visit");
        clock.Advance(8);
        Check(!visit.Live && visit.Redeem(SignVisit(3),pair,binding)==null,"lost heartbeat closes the lease");
        Check(!await access.PermittedAsync(id,target,1) && await access.PermittedAsync(id,target,3),"stale generation refused");
        Check(await db.History.CountAsync()==7,"audit saved");
        Check(await device.CompleteAsync(db,await Answer(db)) && await access.PermittedAsync(id,target,3)
            && await db.Assignments.CountAsync()==1,"repeat enrolment preserves grant and generation");
        await app.StopAsync();
    }
    await using(var app=Portal.Create(path,code,48739))
    {
        await app.StartAsync();
        Check(await Send("me",null,200)=="{\"signIn\":true}","restart invalidates browser session");
        await Send("verify",auth.Assert(await SignIn(),origin));
        await Send("grant",new Change(target,3,false));
        using var scope = app.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AccountDb>();
        Check(await device.CompleteAsync(db,await Answer(db)) &&
            await db.Assignments.AnyAsync(a => !a.Enabled && a.Generation == 4),"revocation survives re-registration");
        await app.StopAsync();
    }
    Console.WriteLine(count+" checks passed using a simulated authenticator and scratch database.");
}

finally
{
    Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
    foreach(var suffix in new[]{"","-shm","-wal","-journal"})File.Delete(path+suffix);
    scratch.Delete();
}

sealed class PilotClock : TimeProvider
{
    private DateTimeOffset time = DateTimeOffset.UtcNow;
    public override DateTimeOffset GetUtcNow() => time;
    public void Advance(int seconds) => time = time.AddSeconds(seconds);
}
