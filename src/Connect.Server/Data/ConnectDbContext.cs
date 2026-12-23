using Microsoft.EntityFrameworkCore;

namespace Connect.Server.Data;

/// <summary>An isolated Link v3 Scope (trust domain). The server stores public keys, signed revocation state, and ciphertext only.</summary>
public sealed class LinkScope
{
    public string Id { get; set; } = "";
    public string AdminPublicKey { get; set; } = "";
    public string Record { get; set; } = "";
    public long Epoch { get; set; }
    public string RevocationState { get; set; } = "";
    public string RevocationSignature { get; set; } = "";
    public long CreatedAt { get; set; }
}

/// <summary>A single-use, time-limited Link v3 invite registered by the scope admin.</summary>
public sealed class ScopeInvite
{
    public string Id { get; set; } = "";
    public string ScopeId { get; set; } = "";
    public string Kind { get; set; } = "any";
    public long ExpiresAt { get; set; }
    public bool Used { get; set; }
    public long CreatedAt { get; set; }
}

/// <summary>An enrolled Link v3 node (box or browser) inside a scope.</summary>
public sealed class ScopeNode
{
    public string Id { get; set; } = "";
    public string ScopeId { get; set; } = "";
    public string Kind { get; set; } = "box";
    public string PublicKey { get; set; } = "";
    public string TokenHash { get; set; } = "";
    public string Record { get; set; } = "";
    public string Grant { get; set; } = "";
    public string GrantSignature { get; set; } = "";
    public string JoinProof { get; set; } = "";
    public string JoinSignature { get; set; } = "";
    public long CreatedAt { get; set; }
    public long? ExpiresAt { get; set; }
    public long? LastSeenAt { get; set; }
    public string? LastUserAgent { get; set; }
    public string? LastIp { get; set; }
    public string? LastLocation { get; set; }
}

/// <summary>Zero-knowledge encrypted Passkey-PRF vault blob. The server stores only an auth public key and opaque AES-256-GCM ciphertext.</summary>
public sealed class LinkVault
{
    public string Id { get; set; } = "";
    public string AuthPublicKey { get; set; } = "";
    public string Ciphertext { get; set; } = "";
    public long UpdatedAt { get; set; }
}

public sealed class ConnectDbContext(DbContextOptions<ConnectDbContext> options) : DbContext(options)
{
    public DbSet<LinkScope> Scopes => Set<LinkScope>();
    public DbSet<ScopeInvite> ScopeInvites => Set<ScopeInvite>();
    public DbSet<ScopeNode> ScopeNodes => Set<ScopeNode>();
    public DbSet<LinkVault> Vaults => Set<LinkVault>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.Entity<LinkScope>().HasKey(x => x.Id);
        builder.Entity<LinkScope>().Property(x => x.Record).HasMaxLength(LinkV3Protocol.MaximumRecordLength);

        builder.Entity<ScopeInvite>().HasKey(x => new { x.ScopeId, x.Id });
        builder.Entity<ScopeInvite>().HasOne<LinkScope>().WithMany().HasForeignKey(x => x.ScopeId).OnDelete(DeleteBehavior.Cascade);

        builder.Entity<ScopeNode>().HasKey(x => new { x.ScopeId, x.Id });
        builder.Entity<ScopeNode>().HasIndex(x => x.TokenHash).IsUnique();
        builder.Entity<ScopeNode>().HasIndex(x => x.ScopeId);
        builder.Entity<ScopeNode>().Property(x => x.Record).HasMaxLength(LinkV3Protocol.MaximumRecordLength);
        builder.Entity<ScopeNode>().HasOne<LinkScope>().WithMany().HasForeignKey(x => x.ScopeId).OnDelete(DeleteBehavior.Cascade);

        builder.Entity<LinkVault>().HasKey(x => x.Id);
        builder.Entity<LinkVault>().Property(x => x.Ciphertext).HasMaxLength(48000);
    }

    public async Task EnsureV3SchemaAsync(CancellationToken ct = default)
    {
        await Database.ExecuteSqlRawAsync("""
            CREATE TABLE IF NOT EXISTS "Scopes" (
                "Id" TEXT NOT NULL CONSTRAINT "PK_Scopes" PRIMARY KEY,
                "AdminPublicKey" TEXT NOT NULL,
                "Record" TEXT NOT NULL,
                "Epoch" INTEGER NOT NULL,
                "RevocationState" TEXT NOT NULL,
                "RevocationSignature" TEXT NOT NULL,
                "CreatedAt" INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS "ScopeInvites" (
                "Id" TEXT NOT NULL,
                "ScopeId" TEXT NOT NULL,
                "Kind" TEXT NOT NULL,
                "ExpiresAt" INTEGER NOT NULL,
                "Used" INTEGER NOT NULL,
                "CreatedAt" INTEGER NOT NULL,
                CONSTRAINT "PK_ScopeInvites" PRIMARY KEY ("ScopeId", "Id"),
                CONSTRAINT "FK_ScopeInvites_Scopes_ScopeId" FOREIGN KEY ("ScopeId") REFERENCES "Scopes" ("Id") ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS "ScopeNodes" (
                "Id" TEXT NOT NULL,
                "ScopeId" TEXT NOT NULL,
                "Kind" TEXT NOT NULL,
                "PublicKey" TEXT NOT NULL,
                "TokenHash" TEXT NOT NULL,
                "Record" TEXT NOT NULL,
                "Grant" TEXT NOT NULL,
                "GrantSignature" TEXT NOT NULL,
                "JoinProof" TEXT NOT NULL,
                "JoinSignature" TEXT NOT NULL,
                "CreatedAt" INTEGER NOT NULL,
                "ExpiresAt" INTEGER NULL,
                "LastSeenAt" INTEGER NULL,
                "LastUserAgent" TEXT NULL,
                "LastIp" TEXT NULL,
                "LastLocation" TEXT NULL,
                CONSTRAINT "PK_ScopeNodes" PRIMARY KEY ("ScopeId", "Id"),
                CONSTRAINT "FK_ScopeNodes_Scopes_ScopeId" FOREIGN KEY ("ScopeId") REFERENCES "Scopes" ("Id") ON DELETE CASCADE
            );
            CREATE UNIQUE INDEX IF NOT EXISTS "IX_ScopeNodes_TokenHash" ON "ScopeNodes" ("TokenHash");
            CREATE INDEX IF NOT EXISTS "IX_ScopeNodes_ScopeId" ON "ScopeNodes" ("ScopeId");
            CREATE TABLE IF NOT EXISTS "Vaults" (
                "Id" TEXT NOT NULL CONSTRAINT "PK_Vaults" PRIMARY KEY,
                "AuthPublicKey" TEXT NOT NULL,
                "Ciphertext" TEXT NOT NULL,
                "UpdatedAt" INTEGER NOT NULL
            );
            """, ct);

        // Migrate pre-existing ScopeNodes tables that predate temporary session ExpiresAt.
        await using var conn = Database.GetDbConnection();
        var shouldClose = conn.State != System.Data.ConnectionState.Open;
        if (shouldClose) await conn.OpenAsync(ct);
        try
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "PRAGMA table_info(\"ScopeNodes\");";
            var existingCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            await using (var reader = await cmd.ExecuteReaderAsync(ct))
            {
                while (await reader.ReadAsync(ct))
                {
                    existingCols.Add(reader.GetString(1));
                }
            }
            if (!existingCols.Contains("ExpiresAt"))
                await Database.ExecuteSqlRawAsync("""ALTER TABLE "ScopeNodes" ADD COLUMN "ExpiresAt" INTEGER NULL;""", ct);
            if (!existingCols.Contains("LastSeenAt"))
                await Database.ExecuteSqlRawAsync("""ALTER TABLE "ScopeNodes" ADD COLUMN "LastSeenAt" INTEGER NULL;""", ct);
            if (!existingCols.Contains("LastUserAgent"))
                await Database.ExecuteSqlRawAsync("""ALTER TABLE "ScopeNodes" ADD COLUMN "LastUserAgent" TEXT NULL;""", ct);
            if (!existingCols.Contains("LastIp"))
                await Database.ExecuteSqlRawAsync("""ALTER TABLE "ScopeNodes" ADD COLUMN "LastIp" TEXT NULL;""", ct);
            if (!existingCols.Contains("LastLocation"))
                await Database.ExecuteSqlRawAsync("""ALTER TABLE "ScopeNodes" ADD COLUMN "LastLocation" TEXT NULL;""", ct);
        }
        finally
        {
            if (shouldClose) await conn.CloseAsync();
        }
    }
}
