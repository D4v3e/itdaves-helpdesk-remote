using System.Net;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static Helpdesk.VisitPair;

namespace Helpdesk;

[SupportedOSPlatform("windows")]
public static class ReceiverVisit
{
    public static async Task RunAsync()
    {
        var pair=VisitPair.Load("receiver");
        Console.Title="IT Dave's Helpdesk | GrokHouse account test";
        Console.WriteLine("Temporary account test. Close this window to end the visit.");
        using var key=CngKey.Open("ITDave.Helpdesk.Pilot.Registration.v1",
            CngProvider.MicrosoftSoftwareKeyStorageProvider,CngKeyOpenOptions.MachineKey);
        if(!key.IsMachineKey || key.KeyUsage!=CngKeyUsages.Signing ||
            key.ExportPolicy!=CngExportPolicies.None || key.Algorithm.Algorithm!="ECDSA_P256")
            throw new InvalidOperationException("Unexpected registration key");
        using var signer=new ECDsaCng(key);
        var q=signer.ExportParameters(false).Q;
        byte[] point=[4,..q.X!,..q.Y!];
        using var handler=new HttpClientHandler {
            AllowAutoRedirect=false, UseProxy=false, UseCookies=false,
            ServerCertificateCustomValidationCallback=(_,cert,_,errors) =>
                errors==System.Net.Security.SslPolicyErrors.None &&
                cert?.GetCertHashString(HashAlgorithmName.SHA256)==pair.Leaf
        };
        using var http=new HttpClient(handler) {
            BaseAddress=new Uri(PilotSite.Origin), Timeout=TimeSpan.FromSeconds(4),
            MaxResponseContentBufferSize=4096
        };
        http.DefaultRequestHeaders.Add("Origin",PilotSite.Origin);
        http.DefaultRequestHeaders.Add("X-Helpdesk","1");
        using var cancel=new CancellationTokenSource(TimeSpan.FromMinutes(12));
        var ct=cancel.Token;
        using var desktop=new DesktopVisit(pair);
        Status("Receiver opened");
        var challenge=await desktop.ReadChallengeAsync(ct);
        Status("Receiver encrypted office socket");
        for(int sequence=0;sequence<=120 && desktop.Connected;sequence++)
        {
            var signature=signer.SignData(VisitProof.Message(pair,challenge,sequence),
                HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            using var reply=await http.PostAsJsonAsync("/receiver/visit",new VisitProof(challenge,sequence,point,signature),ct);
            if(sequence==0 && reply.StatusCode==HttpStatusCode.OK)
            {
                await desktop.DeliverAsync(await reply.Content.ReadAsByteArrayAsync(ct),ct);
                Status("Receiver redeemed single-use grant");
            }
            else if(sequence>0 && reply.StatusCode==HttpStatusCode.NoContent)
            {
                await desktop.PulseAsync(ct);
                if(sequence==1 || sequence%5==0) Status("Receiver office lease active");
            }
            else { Status("Receiver grant closed"); return; }
            await Task.Delay(2000,ct);
        }
        Status("Receiver connection ended");
    }
}
