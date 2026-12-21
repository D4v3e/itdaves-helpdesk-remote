using System.Net.Http.Json;
using System.Security.Cryptography;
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
if(args is ["--ui",var fixturePath])
{
    if(!Console.IsOutputRedirected || !Console.IsInputRedirected ||
        !Path.GetFullPath(fixturePath).StartsWith(Path.GetTempPath()+"itd-browser-",StringComparison.OrdinalIgnoreCase)
        || Directory.EnumerateFileSystemEntries(fixturePath).Any())return;
    var invite=RandomNumberGenerator.GetHexString(32);
    await using var ui=Portal.Create(Path.Combine(fixturePath,"fixture.db"),invite,48739);
    await ui.StartAsync();
    Console.WriteLine(invite);
    Console.ReadLine();
    await ui.StopAsync();
    return;
}
var scratch=Directory.CreateTempSubdirectory("itd-account-check-");
var path=Path.Combine(scratch.FullName,"scratch.db");
var code=RandomNumberGenerator.GetHexString(32);
var target=RandomNumberGenerator.GetHexString(64);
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
        db.Assignments.Add(new(){Account=id,Receiver=target,Label="Synthetic lab PC"});
        await db.SaveChangesAsync();
        Check(!await access.PermittedAsync(id,target,0),"no default grant");
        await Send("grant",change);
        Check(await access.PermittedAsync(id,target,1),"approved pair");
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
        Check(!await access.PermittedAsync(id,target,1),"old grant refused");
        await Send("grant",new Change(target,2,true));
        Check(!await access.PermittedAsync(id,target,1) && await access.PermittedAsync(id,target,3),"stale generation refused");
        Check(await db.History.CountAsync()==6,"audit saved");
        await app.StopAsync();
    }
    await using(var app=Portal.Create(path,code,48739))
    {
        await app.StartAsync();
        Check(await Send("me",null,200)=="{\"signIn\":true}","restart invalidates browser session");
        await Send("verify",auth.Assert(await SignIn(),origin));
        await Send("grant",new Change(target,3,false));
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
