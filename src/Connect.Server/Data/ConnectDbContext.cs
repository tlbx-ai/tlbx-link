using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Connect.Server.Data;

public sealed class ConnectUser : IdentityUser;

/// <summary>A registered computer. The server stores hashes and the encrypted record only (docs/PROTOCOL.md).</summary>
public sealed class Device
{
    public string Id { get; set; } = "";
    public string OwnerId { get; set; } = "";
    /// <summary>Lowercase hex SHA-256 of the vault token derived from the user's Link key.</summary>
    public string VaultHash { get; set; } = "";
    /// <summary>SHA-256 of the computer's bearer token.</summary>
    public string TokenHash { get; set; } = "";
    /// <summary>AES-256-GCM ciphertext of the computer's display data; opaque to the server.</summary>
    public string Record { get; set; } = "";
    public long CreatedAt { get; set; }
}

public sealed class ConnectDbContext(DbContextOptions<ConnectDbContext> options)
    : IdentityDbContext<ConnectUser>(options)
{
    public DbSet<Device> Devices => Set<Device>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.Entity<ConnectUser>().Ignore(x => x.Email);
        builder.Entity<ConnectUser>().Ignore(x => x.NormalizedEmail);
        builder.Entity<ConnectUser>().Ignore(x => x.EmailConfirmed);
        builder.Entity<Device>().HasKey(x => x.Id);
        builder.Entity<Device>().HasIndex(x => x.TokenHash).IsUnique();
        builder.Entity<Device>().HasIndex(x => x.OwnerId);
        builder.Entity<Device>().HasIndex(x => x.VaultHash);
        builder.Entity<Device>().Property(x => x.Record).HasMaxLength(LinkProtocol.MaximumRecordLength);
        builder.Entity<Device>().HasOne<ConnectUser>().WithMany().HasForeignKey(x => x.OwnerId).OnDelete(DeleteBehavior.Cascade);
    }
}
