using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Helpdesk;

public sealed class AccountDb(DbContextOptions<AccountDb> options) : IdentityDbContext<IdentityUser>(options)
{
    public DbSet<Assignment> Assignments => Set<Assignment>();
    public DbSet<Audit> History => Set<Audit>();

    protected override void OnModelCreating(ModelBuilder model)
    {
        base.OnModelCreating(model);
        model.Entity<Assignment>().HasKey(a => new { a.Account, a.Receiver });
        model.Entity<Assignment>().HasOne<IdentityUser>().WithMany().HasForeignKey(a=>a.Account);
    }
}

public sealed class Assignment
{
    public required string Account { get; set; }
    public required string Receiver { get; set; }
    public required string Label { get; set; }
    public long Generation { get; set; }
    public bool Enabled { get; set; }
}

public sealed class Audit
{
    public long Id { get; set; }
    public required string Account { get; set; }
    public required string Action { get; set; }
    public string? Receiver { get; set; }
    public DateTime At { get; set; } = DateTime.UtcNow;
}

// Receiver identity comes from verified enrolment. An ID typed in a browser is never an enrolment.
public sealed class Access(AccountDb db, PilotSite? site = null)
{
    public IQueryable<Assignment> ForOwner(string account)
    {
        var assignments = db.Assignments.Where(a => a.Account == account);
        if (site == null) return assignments;
        var fingerprint = site.Binding?.Fingerprint;
        var label = site.Binding?.Label;
        return assignments.Where(a => a.Receiver == fingerprint && a.Label == label);
    }

    public async Task<bool> ChangeAsync(string account, string receiver, long generation, bool allow)
    {
        if (generation < 0 || generation == long.MaxValue) return false;
        await using var tx = await db.Database.BeginTransactionAsync();
        var changed = await ForOwner(account).Where(a => a.Receiver == receiver
            && a.Generation == generation && a.Enabled != allow)
            .ExecuteUpdateAsync(s => s.SetProperty(a => a.Enabled, allow)
                .SetProperty(a => a.Generation, generation + 1));
        if (changed != 1) return false;
        db.History.Add(new() { Account = account, Receiver = receiver,
            Action = allow ? "Grant enabled" : "Grant revoked" });
        await db.SaveChangesAsync();
        await tx.CommitAsync();
        return true;
    }

    public Task<bool> PermittedAsync(string account, string receiver, long generation) =>
        ForOwner(account).AsNoTracking().AnyAsync(a => a.Receiver == receiver
            && a.Enabled && a.Generation == generation && generation > 0);
}
