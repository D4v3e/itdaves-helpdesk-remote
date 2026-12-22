using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Helpdesk;

public sealed record VisitProof(string Challenge, int Sequence, byte[] PublicPoint, byte[] Signature)
{
    public static bool ValidChallenge(string? value) =>
        value is {Length:48} && value.All(char.IsAsciiLetterOrDigit);

    public static byte[] Message(VisitPair pair, string challenge, int sequence) =>
        Encoding.ASCII.GetBytes("ITD desktop visit v1\n" + PilotSite.Origin + "\n" +
            pair.Viewer + "\n" + pair.Receiver + "\n" + challenge + "\n" +
            sequence.ToString(CultureInfo.InvariantCulture));

    public bool Verified(VisitPair pair, ReceiverBinding binding)
    {
        if (!ValidChallenge(Challenge) || Sequence is < 0 or > 450) return false;
        return Enrolment.Verify(binding, new(PublicPoint,Signature), Message(pair,Challenge,Sequence));
    }
}

// Owned by the account site's serialised action gate. No ticket is persisted.
// A login uses the same challenge/response check as a normal RustDesk connection.
public sealed class Visit(string owner, string session, string receiver, long generation,
    TimeProvider clock) : IDisposable
{
    private readonly DateTimeOffset deadline = clock.GetUtcNow().AddMinutes(15);
    private DateTimeOffset next = clock.GetUtcNow().AddSeconds(60);
    private string? challenge;
    private byte[]? verifier;
    private int sequence;
    private bool closed;
    public string Owner => owner;
    public string Session => session;
    public string Receiver => receiver;
    public long Generation => generation;
    public bool Live => !closed && clock.GetUtcNow() < next && clock.GetUtcNow() < deadline;
    public string Status => !Live ? "Ended" : sequence > 1 ? "Relay verified" :
        sequence == 1 ? "Authenticating" : challenge == null ? "Opening viewer" : "Verifying receiver";

    public async Task<bool> AllowedAsync(Access access, string? signedInAccount) =>
        Live && owner == signedInAccount && await access.PermittedAsync(owner,receiver,generation) && Live;

    public byte[]? Offer(string value)
    {
        if (!Live || challenge != null || !VisitProof.ValidChallenge(value)) return null;
        challenge = value;
        next = clock.GetUtcNow().AddSeconds(8);
        verifier = RandomNumberGenerator.GetBytes(32);
        return verifier.ToArray();
    }

    public byte[]? Redeem(VisitProof proof, VisitPair pair, ReceiverBinding binding)
    {
        if (!Live || challenge == null || receiver != binding.Fingerprint ||
            sequence != proof.Sequence || challenge != proof.Challenge ||
            !proof.Verified(pair,binding) || !Live) return null;
        var reply = sequence == 0 ? verifier : Array.Empty<byte>();
        verifier = null;
        sequence++;
        next = clock.GetUtcNow().AddSeconds(7);
        return reply;
    }

    public void Dispose()
    {
        closed = true;
        if (verifier != null) CryptographicOperations.ZeroMemory(verifier);
        verifier = null;
    }
}
