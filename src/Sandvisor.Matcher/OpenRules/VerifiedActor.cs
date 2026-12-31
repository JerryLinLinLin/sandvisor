namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// What the host has verified itself about the process behind a match. Guest claims never go in here.
/// </summary>
/// <param name="ImageName">Name of the program file on disk.</param>
/// <param name="OriginalFileName">
/// Name that the publisher gave the file. The guest agent reads it from the file together with the hash that the
/// signature is checked against, so it is as reliable as that hash.
/// </param>
/// <param name="SignerTier">Tier of the verified signature.</param>
/// <param name="SignerOrg">Organization that signed the file.</param>
public readonly record struct VerifiedActor(
    string ImageName,
    string? OriginalFileName,
    ActorSignerTier SignerTier,
    string? SignerOrg);
