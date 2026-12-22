using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Helpdesk;

// IT provisions only public configuration. The executable and its DLLs must
// be in the administrator-owned, side-by-side folder, never an installed copy.
public sealed record VisitPair(string Viewer, string Receiver, string Computer, string Role,
    string Relay, string Leaf, Dictionary<string,string> Files)
{
    public const string Home = @"C:\Program Files\ITD-Account-Pilot\service-1";
    public static string Client => Path.Combine(Home,"client","ITDavesHelpdesk.exe");
    public static void Status(string state)
    {
        // Fixed milestones only. Never include a challenge, device ID or exception message.
        var dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ITDave","Service-1");
        Directory.CreateDirectory(dir);
        var line=DateTimeOffset.UtcNow.ToString("u")+" "+state;
        Console.WriteLine(line);
        File.AppendAllText(Path.Combine(dir,"status.log"),line+Environment.NewLine);
    }
    public static bool ValidId(string value) => value is { Length: >= 6 and <= 12 } && value[0] != '0' &&
        value.All(char.IsAsciiDigit);
    public static VisitPair Load(string role)
    {
        if (!OperatingSystem.IsWindows() || !Environment.UserInteractive ||
            !string.Equals(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory),Home,
                StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Use the private pilot folder");
        var data = JsonSerializer.Deserialize<VisitPair>(File.ReadAllBytes(Path.Combine(Home,"visit.json")));
        if (data == null || data.Role != role || data.Computer != Environment.MachineName ||
            !ValidId(data.Receiver) || !ValidId(data.Viewer) || data.Receiver == data.Viewer ||
            data.Leaf.Length != 64 || !data.Leaf.All(char.IsAsciiHexDigitUpper) ||
            IPAddress.Parse(data.Relay).GetAddressBytes().Length != 4)
            throw new InvalidDataException("Invalid test pair");
        return data;
    }

    public void VerifyFolder()
    {
        var root = Path.GetDirectoryName(Client)!;
        if (new DirectoryInfo(root).LinkTarget != null || new DirectoryInfo(Home).LinkTarget != null ||
            !Files.ContainsKey("ITDavesHelpdesk.exe") || !Files.ContainsKey("librustdesk.dll") ||
            !Files.ContainsKey("data/app.so") || Files.ContainsKey("custom.txt"))
            throw new InvalidDataException("Unsupported test folder");
        int count=0;
        foreach(var file in Directory.EnumerateFiles(root,"*",SearchOption.AllDirectories))
        {
            var leaf=Path.GetRelativePath(root,file).Replace('\\','/');
            if (!Files.TryGetValue(leaf,out string? expected) || new FileInfo(file).LinkTarget != null)
                throw new InvalidDataException("Unexpected test file");
            using var read=File.OpenRead(file);
            if(expected!=Convert.ToHexString(SHA256.HashData(read))) throw new InvalidDataException("Test file mismatch");
            count++;
        }
        if(count!=Files.Count) throw new InvalidDataException("Incomplete test folder");
    }
}

public sealed class DesktopVisit : IDisposable
{
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(byte[]? table, ref int bytes, bool sorted,
        int family, int tableClass, uint reserved);

    // IPv4 MIB_TCPTABLE_OWNER_PID, established rows only. Check the exact network
    // socket reported by the RustDesk stream instead of any process on the machine.
    internal static bool OnRelay(int pid, int port, string relay)
    {
        int size=0;
        if(GetExtendedTcpTable(null,ref size,false,2,5,0)!=122 || size is <4 or >16777216) return false;
        var rows=new byte[size];
        if(GetExtendedTcpTable(rows,ref size,false,2,5,0)!=0) return false;
        int count=BitConverter.ToInt32(rows,0);
        if(count<1 || count>(size-4)/24) return false;
        var address=IPAddress.Parse(relay).GetAddressBytes();
        for(int i=0;i<count;i++)
        {
            int at=4+24*i;
            if(BitConverter.ToInt32(rows,at)==5 && BitConverter.ToInt32(rows,at+20)==pid &&
                (rows[at+8]*256+rows[at+9])==port && (rows[at+16]*256+rows[at+17])==21117 &&
                rows.AsSpan(at+12,4).SequenceEqual(address)) return true;
        }
        return false;
    }

    private readonly NamedPipeServerStream pipe;
    private readonly Process process;
    private readonly VisitPair pair;
    private int port;
    private readonly string local,remote;
    public bool Connected => !process.HasExited && port>0 && OnRelay(process.Id,port,pair.Relay);
    public bool Exited => process.HasExited;

    public DesktopVisit(VisitPair pair)
    {
        pair.VerifyFolder();
        // The installed SYSTEM server shares the desktop and executable name.
        // Track only this user's own pilot child. The marker never grants access.
        var state=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ITDave","Service-1");
        Directory.CreateDirectory(state);
        var marker=Path.Combine(state,"previous.pid");
        using var guard=new FileStream(Path.Combine(state,"launch.lock"),FileMode.OpenOrCreate,
            FileAccess.ReadWrite,FileShare.None);
        if(File.Exists(marker))
        {
            if(!int.TryParse(File.ReadAllText(marker),out var previous) || previous<=0)
                throw new InvalidDataException("Invalid test process marker");
            foreach(var other in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(VisitPair.Client)))
            {
                using(other)
                    if(other.Id==previous) throw new InvalidOperationException("A test client is already running");
            }
        }
        this.pair=pair;
        bool viewer=pair.Role=="viewer";
        (local,remote)=viewer ? (pair.Viewer,pair.Receiver) : (pair.Receiver,pair.Viewer);
        var id=Guid.NewGuid().ToString("N");
        pipe=new NamedPipeServerStream("ITDVisit-"+id,PipeDirection.InOut,1,PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
        var start=new ProcessStartInfo(VisitPair.Client) {
            UseShellExecute=false, WorkingDirectory=Path.GetDirectoryName(VisitPair.Client)!
        };
        start.Environment["ITD_VISIT_PIPE"]=id;
        start.Environment["ITD_VISIT_BROKER"]=Environment.ProcessId.ToString();
        start.Environment["ITD_VISIT_ROLE"]=pair.Role;
        start.Environment["ITD_VISIT_ID"]=local;
        start.Environment["ITD_VISIT_PEER"]=remote;
        if(viewer)
        {
            start.ArgumentList.Add("--connect");
            start.ArgumentList.Add(remote);
            start.ArgumentList.Add("--relay");
        }
        try {
            process=Process.Start(start) ?? throw new InvalidOperationException("Viewer unavailable");
            try { File.WriteAllText(marker,process.Id.ToString()); }
            catch { process.CloseMainWindow(); process.Dispose(); throw; }
        }
        catch { pipe.Dispose(); throw; }
    }

    public async Task<string> ReadChallengeAsync(CancellationToken cancel)
    {
        await pipe.WaitForConnectionAsync(cancel);
        if(process.HasExited || !GetNamedPipeClientProcessId(pipe.SafePipeHandle,out var pid) || pid != process.Id)
            throw new InvalidDataException("Wrong local app");
        byte[] text=new byte[100];
        int length=0;
        while(length<text.Length)
        {
            int got=await pipe.ReadAsync(text.AsMemory(length),cancel);
            if(got==0) break;
            length+=got;
            if(text[length-1]==10) break;
        }
        if(length==0 || text[length-1]!=10) throw new InvalidDataException("Incomplete request");
        var fields=Encoding.ASCII.GetString(text,0,length-1).Split(' ');
        if(fields.Length!=6 || fields[0]!="ITD1" || fields[1]!=pair.Role || fields[2]!=local ||
            fields[3]!=remote || !ushort.TryParse(fields[4],out var localPort) ||
            !VisitProof.ValidChallenge(fields[5])) throw new InvalidDataException("Wrong peer");
        port=localPort;
        if(!Connected) throw new InvalidOperationException("Office relay not verified");
        return fields[5];
    }

    public async Task DeliverAsync(byte[] verifier, CancellationToken cancel)
    {
        try {
            if(verifier.Length!=32 || !Connected) throw new InvalidOperationException("Visit not available");
            await pipe.WriteAsync(verifier,cancel);
            await pipe.FlushAsync(cancel);
        } finally { CryptographicOperations.ZeroMemory(verifier); }
    }

    public Task PulseAsync(CancellationToken cancel) => pipe.WriteAsync(new byte[]{1},cancel).AsTask();
    public void Dispose()
    {
        pipe.Dispose();
        if (!process.HasExited) process.CloseMainWindow();
        process.Dispose();
    }
}
