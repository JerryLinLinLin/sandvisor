using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

namespace Sandvisor.Core.Protocols;

public static partial class ResourceIdValidator
{
    public static bool IsValidId(string? id)
    {
        if (string.IsNullOrEmpty(id) || id.Length > 64)
        {
            return false;
        }

        return ValidResourceIdRegex().IsMatch(id);
    }

    public static void ValidateOrThrow(string? id, [CallerArgumentExpression(nameof(id))] string paramName = "")
    {
        if (!IsValidId(id))
        {
            throw new ArgumentException(
                $"Resource identifier '{id}' is invalid. Identifiers must match ^[A-Za-z0-9_-]{{1,64}}$.",
                paramName);
        }
    }

    public static bool IsPathWithinDirectory(string candidatePath, string rootDirectory)
    {
        if (string.IsNullOrWhiteSpace(candidatePath) || string.IsNullOrWhiteSpace(rootDirectory))
        {
            return false;
        }

        string fullCandidate;
        string fullRoot;
        try
        {
            fullCandidate = Path.GetFullPath(candidatePath);
            fullRoot = Path.GetFullPath(rootDirectory);
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
        catch (PathTooLongException)
        {
            return false;
        }

        string normalizedCandidate = TrimTrailingSeparators(fullCandidate);
        string normalizedRoot = TrimTrailingSeparators(fullRoot);
        string rootPrefix = normalizedRoot.EndsWith(Path.DirectorySeparatorChar)
            ? normalizedRoot
            : normalizedRoot + Path.DirectorySeparatorChar;

        return normalizedCandidate.Length > rootPrefix.Length
            && normalizedCandidate.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase);
    }

    private static string TrimTrailingSeparators(string fullPath)
    {
        string? root = Path.GetPathRoot(fullPath);
        if (!string.IsNullOrEmpty(root)
            && string.Equals(fullPath, root, StringComparison.OrdinalIgnoreCase))
        {
            return fullPath;
        }

        return fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    [GeneratedRegex(@"\A[A-Za-z0-9_-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ValidResourceIdRegex();
}
