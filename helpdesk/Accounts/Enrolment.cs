using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;

namespace Helpdesk;

// Provisioned with the site by IT over the existing authenticated management route.
// The label and the SHA-256 fingerprint are never taken from the enrolment request.
public sealed record ReceiverBinding(string Label, string Fingerprint)
{
    public void Validate()
    {
        if (Label is not { Length: > 0 and <= 40 } || !char.IsAsciiLetterOrDigit(Label[0]) ||
            !Label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-' || c == ' ') ||
            Fingerprint is not { Length: 64 } || !Fingerprint.All(char.IsAsciiHexDigitUpper))
            throw new InvalidDataException("Invalid pilot receiver binding");
    }
}

public sealed record EnrolmentProof(byte[] PublicPoint, byte[] Signature);

// The single-receiver pilot has at most one outstanding challenge. No session
// credential, permission or remote desktop operation is issued by this flow.
public sealed class Enrolment(ReceiverBinding binding, TimeProvider clock)
{
    private sealed record Pending(string Account, byte[] Nonce, DateTimeOffset Expires);
    private Pending? pending;

    public async Task<byte[]?> BeginAsync(AccountDb db)
    {
        var owner = await db.Users.Select(u => u.Id).SingleOrDefaultAsync();
        if (owner == null) return null;
        var challenge = new Pending(owner, RandomNumberGenerator.GetBytes(32),
            clock.GetUtcNow().AddSeconds(60));
        Interlocked.Exchange(ref pending, challenge);
        return challenge.Nonce;
    }

    public static bool Verify(ReceiverBinding identity, EnrolmentProof proof, byte[] message)
    {
        if (proof.PublicPoint is not { Length: 65 } point || point[0] != 4 ||
            proof.Signature is not { Length: 64 } ||
            Convert.ToHexString(SHA256.HashData(point)) != identity.Fingerprint)
            return false;
        try
        {
            using var verifier = ECDsa.Create(new ECParameters {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = point[1..33], Y = point[33..] }
            });
            return verifier.VerifyData(message, proof.Signature,
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException) { return false; }
    }

    public async Task<bool> CompleteAsync(AccountDb db, EnrolmentProof proof)
    {
        var challenge = Interlocked.Exchange(ref pending, null);
        var prefix = Encoding.ASCII.GetBytes("ITD enrol v1\n" + PilotSite.Origin + "\n");
        if (challenge == null || challenge.Expires <= clock.GetUtcNow() ||
            !Verify(binding, proof, [..prefix, ..challenge.Nonce])) return false;
        await using var tx = await db.Database.BeginTransactionAsync();
        if (challenge.Expires <= clock.GetUtcNow() ||
            !await db.Users.AnyAsync(u => u.Id == challenge.Account)) return false;
        var previous = await db.Assignments.AsNoTracking().SingleOrDefaultAsync();
        if (previous != null)
            return previous.Account == challenge.Account && previous.Receiver == binding.Fingerprint
                && previous.Label == binding.Label;
        db.Assignments.Add(new() { Account = challenge.Account, Label = binding.Label,
            Receiver = binding.Fingerprint, Enabled = false });
        db.History.Add(new() { Account = challenge.Account, Receiver = binding.Fingerprint,
            Action = "Computer verified · " + binding.Label });
        await db.SaveChangesAsync();
        await tx.CommitAsync();
        return true;
    }
}
