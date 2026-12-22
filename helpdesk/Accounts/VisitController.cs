using System.Security.Cryptography;

namespace Helpdesk;

// A single physical pair for the private test. All changes use the same gate
// as WebAuthn sessions and grant revocation, including the receiver's renewals.
public sealed class VisitController(VisitPair pair, ReceiverBinding receiver, SemaphoreSlim gate,
    IServiceScopeFactory scopes, Func<string,string?> sessionOwner, CancellationToken stopping)
{
    private Visit? current;
    public string? Status(string owner) => current?.Owner==owner ? current.Status : null;
    private static async Task Audit(AccountDb db,Visit visit,string action)
    {
        db.History.Add(new() { Account=visit.Owner, Receiver=visit.Receiver, Action=action });
        await db.SaveChangesAsync();
        VisitPair.Status(action);
    }
    public void Stop(string owner)
    {
        if(current?.Owner==owner) current.Dispose();
    }
    public void SignOut(string session)
    {
        if(current?.Session==session) current.Dispose();
    }
    public async Task<bool> StartAsync(AccountDb db, Access access, string owner, string session, Change entry)
    {
        if(current!=null || !entry.Enable || entry.Receiver!=receiver.Fingerprint ||
            owner!=sessionOwner(session) || !await access.PermittedAsync(owner,entry.Receiver,entry.Generation))
            return false;
        var visit=new Visit(owner,session,entry.Receiver,entry.Generation,TimeProvider.System);
        await Audit(db,visit,"Office visit requested");
        current=visit;
        _=RunAsync(visit);
        return true;
    }

    public async Task<IResult> RedeemAsync(VisitProof proof,Access access,AccountDb db)
    {
        await gate.WaitAsync(stopping);
        try
        {
            var visit=current;
            if(visit==null || !await visit.AllowedAsync(access,sessionOwner(visit.Session)))
                return Results.Unauthorized();
            var result=visit.Redeem(proof,pair,receiver);
            if(result==null) return Results.Unauthorized();
            if(proof.Sequence==0) {
                try { await Audit(db,visit,"Receiver verified · single-use grant issued"); }
                catch { CryptographicOperations.ZeroMemory(result); visit.Dispose(); throw; }
                if(!visit.Live) {
                    CryptographicOperations.ZeroMemory(result);
                    return Results.Unauthorized();
                }
                return new OneUseResult(result);
            }
            if(proof.Sequence==1) await Audit(db,visit,"Office relay checked on both computers");
            return Results.NoContent();
        }
        finally {gate.Release();}
    }
    private sealed class OneUseResult(byte[] data): IResult
    {
        public async Task ExecuteAsync(HttpContext context)
        {
            try {
                context.Response.ContentType="application/octet-stream";
                context.Response.ContentLength=data.Length;
                await context.Response.Body.WriteAsync(data,context.RequestAborted);
            }
            finally {CryptographicOperations.ZeroMemory(data);}
        }
    }

    private async Task<bool> CheckAsync(Visit visit,string? challenge,DesktopVisit desktop,CancellationToken cancel)
    {
        await gate.WaitAsync(cancel);
        try
        {
            using var scope=scopes.CreateScope();
            var access=scope.ServiceProvider.GetRequiredService<Access>();
            if(current!=visit || !await visit.AllowedAsync(access,sessionOwner(visit.Session))) return false;
            if(challenge==null) return true;
            var value=visit.Offer(challenge);
            if(value==null) return false;
            await desktop.DeliverAsync(value,cancel);
            return true;
        }
        finally {gate.Release();}
    }

    private async Task RunAsync(Visit visit)
    {
        await Task.Yield();
        var result="Office visit closed";
        try
        {
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(stopping);
            limit.CancelAfter(TimeSpan.FromMinutes(15));
            using var desktop=new DesktopVisit(pair);
            VisitPair.Status("Viewer opened");
            var hello=desktop.ReadChallengeAsync(limit.Token);
            while(!hello.IsCompleted)
            {
                if(desktop.Exited || !await CheckAsync(visit,null,desktop,limit.Token)){
                    limit.Cancel();
                    return;
                }
                await Task.WhenAny(hello,Task.Delay(750,limit.Token));
            }
            var challenge=await hello;
            VisitPair.Status("Viewer encrypted office socket");
            if(!await CheckAsync(visit,challenge,desktop,limit.Token)) return;
            while(desktop.Connected && await CheckAsync(visit,null,desktop,limit.Token))
                await Task.Delay(750,limit.Token);
        }
        catch(OperationCanceledException) {result="Office visit expired";}
        catch(System.ComponentModel.Win32Exception ex) {result="Office visit stopped - Windows "+ex.NativeErrorCode;}
        catch(Exception ex) {result="Office visit stopped · "+ex.GetType().Name;}
        finally
        {
            await gate.WaitAsync();
            try
            {
                visit.Dispose();
                current=null;
                using var scope=scopes.CreateScope();
                await Audit(scope.ServiceProvider.GetRequiredService<AccountDb>(),visit,result);
            }
            catch(Exception){Console.Error.WriteLine("Visit closed. Audit unavailable.");}
            finally {gate.Release();}
        }
    }
}
