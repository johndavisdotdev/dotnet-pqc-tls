using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PqcCrypto;

/// <summary>
/// RFC 5280 section 6.1 certificate-policy processing (6.1.2 (a), (d)-(f), 6.1.3 (d)-(f), 6.1.4 (a), (b), (h)-(j),
/// 6.1.5 (a), (b), (g)) for the certificatePolicies, policyMappings, policyConstraints and inhibitAnyPolicy extensions.
/// </summary>
/// <remarks>
/// <para>
/// The valid_policy_tree is represented as the valid_policy_graph of RFC 9618, which yields the same results without
/// the tree's exponential growth: each depth holds at most one node per valid_policy, and a node records all of its
/// parents. Only the nodes of the current depth are kept indexed; the graph is NULL exactly when that depth is empty,
/// so childless ancestors need no explicit pruning: the final result is computed by walking upward from the nodes
/// at the leaf's depth, which reaches exactly the unpruned nodes.
/// </para>
/// <para>Policy qualifiers (CPS pointers, user notices) are informational: they are parsed past and not returned.</para>
/// </remarks>
internal static class ChainPolicyProcessing
{
    internal const string CertificatePoliciesOid = "2.5.29.32";
    internal const string PolicyMappingsOid = "2.5.29.33";
    internal const string PolicyConstraintsOid = "2.5.29.36";
    internal const string InhibitAnyPolicyOid = "2.5.29.54";
    internal const string AnyPolicy = "2.5.29.32.0";

    /// <summary>A valid_policy_graph node. The expected_policy_set starts as { valid_policy } and changes on mapping.</summary>
    private sealed class PolicyNode(string validPolicy)
    {
        public string ValidPolicy { get; } = validPolicy;

        public HashSet<string> ExpectedPolicySet { get; set; } = [validPolicy];

        public List<PolicyNode> Parents { get; } = [];

        public void AddParent(PolicyNode parent)
        {
            if (!Parents.Contains(parent))
            {
                Parents.Add(parent);
            }
        }
    }

    /// <summary>
    /// Runs policy processing over <paramref name="path"/>, ordered from the certificate issued by the trust anchor
    /// (index 0) down to the target certificate (last); the anchor is not part of the path. Problems are recorded on
    /// the elements. Returns the user-constrained policy set (RFC 5280 6.1.6), sorted; empty when none.
    /// </summary>
    public static IReadOnlyList<string> Process(IReadOnlyList<PqcX509ChainElement> path, PqcX509ChainPolicy settings)
    {
        int n = path.Count;

        // 6.1.2 (d)-(f): the initial inputs set a counter to 0, otherwise it starts at n + 1.
        int explicitPolicy = settings.RequireExplicitPolicy ? 0 : n + 1;
        int inhibitAnyPolicy = settings.InhibitAnyPolicy ? 0 : n + 1;
        int policyMapping = settings.InhibitPolicyMapping ? 0 : n + 1;

        // 6.1.2 (a): a single anyPolicy node at depth 0. null represents a NULL graph.
        Dictionary<string, PolicyNode>? level = new() { [AnyPolicy] = new PolicyNode(AnyPolicy) };
        bool reported = false;

        for (int i = 0; i < n; i++)
        {
            var element = path[i];
            var cert = element.Certificate;
            bool isLeaf = i == n - 1;

            // 6.1.3 (d), (e).
            var policies = ReadCertificatePolicies(element);
            if (level is not null && policies is not null)
            {
                bool anyPolicyAllowed = inhibitAnyPolicy > 0 || (!isLeaf && cert.IsSelfIssued);
                level = NextLevel(level, policies, anyPolicyAllowed);
            }
            else
            {
                level = null;
            }

            // 6.1.3 (f).
            if (explicitPolicy == 0 && level is null && !reported)
            {
                element.Add(X509ChainStatusFlags.NoIssuanceChainPolicy,
                    "An explicit policy is required, but no acceptable certificate policy remains at this certificate.");
                reported = true;
            }

            if (!isLeaf)
            {
                // 6.1.4 (a), (b).
                if (ReadPolicyMappings(element) is { } mappings && level is not null)
                {
                    level = ApplyMappings(level, mappings, policyMapping > 0);
                }

                // 6.1.4 (h).
                if (!cert.IsSelfIssued)
                {
                    explicitPolicy = Math.Max(explicitPolicy - 1, 0);
                    policyMapping = Math.Max(policyMapping - 1, 0);
                    inhibitAnyPolicy = Math.Max(inhibitAnyPolicy - 1, 0);
                }

                // 6.1.4 (i).
                if (ReadPolicyConstraints(element) is { } constraints)
                {
                    explicitPolicy = Math.Min(explicitPolicy, constraints.RequireExplicitPolicy ?? int.MaxValue);
                    policyMapping = Math.Min(policyMapping, constraints.InhibitPolicyMapping ?? int.MaxValue);
                }

                // 6.1.4 (j).
                if (ReadInhibitAnyPolicy(element) is { } skipCerts)
                {
                    inhibitAnyPolicy = Math.Min(inhibitAnyPolicy, skipCerts);
                }
            }
            else
            {
                // 6.1.5 (a), (b).
                explicitPolicy = Math.Max(explicitPolicy - 1, 0);
                if (ReadPolicyConstraints(element) is { RequireExplicitPolicy: 0 })
                {
                    explicitPolicy = 0;
                }
            }
        }

        // 6.1.5 (g), then the success condition of 6.1.5: explicit_policy > 0 or a non-NULL graph.
        var result = Intersect(level, settings.CertificatePolicy);
        if (n > 0 && explicitPolicy == 0 && result.Count == 0 && !reported)
        {
            path[^1].Add(X509ChainStatusFlags.NoIssuanceChainPolicy,
                "An explicit policy is required, but the path is not valid for any policy in the initial policy set.");
        }

        return result;
    }

    /// <summary>6.1.3 (d) (1) and (2): builds the nodes of depth i from those of depth i-1.</summary>
    private static Dictionary<string, PolicyNode>? NextLevel(Dictionary<string, PolicyNode> previous, IReadOnlyCollection<string> policies, bool anyPolicyAllowed)
    {
        var next = new Dictionary<string, PolicyNode>();
        previous.TryGetValue(AnyPolicy, out var previousAny);

        // (1) Each explicit policy P links to every node at depth i-1 that expects P, or else to the anyPolicy node.
        foreach (string policy in policies.Where(p => p != AnyPolicy))
        {
            var parents = previous.Values.Where(p => p.ExpectedPolicySet.Contains(policy)).ToList();
            if (parents.Count == 0 && previousAny is not null)
            {
                parents.Add(previousAny);
            }

            if (parents.Count > 0)
            {
                var node = new PolicyNode(policy);
                parents.ForEach(node.AddParent);
                next[policy] = node;
            }
        }

        // (2) anyPolicy in the certificate matches every expected policy not matched in (1), anyPolicy included.
        if (anyPolicyAllowed && policies.Contains(AnyPolicy))
        {
            var matchedExplicitly = next.Keys.ToHashSet();
            foreach (var parent in previous.Values)
            {
                foreach (string expected in parent.ExpectedPolicySet.Where(e => !matchedExplicitly.Contains(e)))
                {
                    if (!next.TryGetValue(expected, out var node))
                    {
                        next[expected] = node = new PolicyNode(expected);
                    }

                    node.AddParent(parent);
                }
            }
        }

        // (3) Pruning is implicit; an empty depth means the graph is NULL.
        return next.Count > 0 ? next : null;
    }

    /// <summary>6.1.4 (b): applies the mappings to the nodes of depth i, or deletes the mapped nodes if mapping is inhibited.</summary>
    private static Dictionary<string, PolicyNode>? ApplyMappings(Dictionary<string, PolicyNode> level, IReadOnlyList<(string IssuerDomain, string SubjectDomain)> mappings, bool mappingAllowed)
    {
        foreach (var group in mappings.GroupBy(m => m.IssuerDomain, m => m.SubjectDomain))
        {
            var subjectDomains = group.ToHashSet();
            if (!mappingAllowed)
            {
                // (2) Delete the node; its now-childless ancestors are pruned implicitly.
                level.Remove(group.Key);
            }
            else if (level.TryGetValue(group.Key, out var node))
            {
                // (1) The node now expects the subject-domain policies instead.
                node.ExpectedPolicySet = subjectDomains;
            }
            else if (level.TryGetValue(AnyPolicy, out var anyNode))
            {
                // (1) No node for the issuer-domain policy, but anyPolicy is valid: add a sibling of the anyPolicy node.
                var mapped = new PolicyNode(group.Key) { ExpectedPolicySet = subjectDomains };
                anyNode.Parents.ForEach(mapped.AddParent);
                level[group.Key] = mapped;
            }
        }

        return level.Count > 0 ? level : null;
    }

    /// <summary>
    /// 6.1.5 (g) as reformulated by RFC 9618: the authorities-constrained set is the valid_policy of each surviving
    /// node whose parent is an anyPolicy node (the policy as named in the anchor's domain, before any mapping), plus
    /// anyPolicy if an all-anyPolicy path survives. It is then intersected with the user-initial-policy-set.
    /// </summary>
    private static IReadOnlyList<string> Intersect(Dictionary<string, PolicyNode>? level, OidCollection userInitialPolicies)
    {
        if (level is null)
        {
            return [];
        }

        // Walk upward from the final depth: exactly the nodes that survive pruning.
        var authorities = new HashSet<string>();
        var visited = new HashSet<PolicyNode>();
        var pending = new Stack<PolicyNode>(level.Values);
        while (pending.TryPop(out var node))
        {
            if (!visited.Add(node))
            {
                continue;
            }

            if (node.ValidPolicy != AnyPolicy && node.Parents.Any(p => p.ValidPolicy == AnyPolicy))
            {
                authorities.Add(node.ValidPolicy);
            }

            foreach (var parent in node.Parents)
            {
                pending.Push(parent);
            }
        }

        if (level.ContainsKey(AnyPolicy))
        {
            authorities.Add(AnyPolicy);
        }

        var initial = userInitialPolicies.Cast<Oid>()
            .Select(o => o.Value).OfType<string>().ToHashSet();
        IEnumerable<string> result;
        if (initial.Count == 0 || initial.Contains(AnyPolicy))
        {
            // (g) (ii): user-initial-policy-set is any-policy.
            result = authorities;
        }
        else
        {
            // (g) (iii): keep the authority policies the user accepts; an anyPolicy path admits all of them.
            result = authorities.Contains(AnyPolicy) ? initial : authorities.Intersect(initial);
        }

        return result.Order(StringComparer.Ordinal).ToList();
    }

    // ---------------------------------------------------------------- extension decoding

    /// <summary>The policy OIDs of certificatePolicies, or null if absent or malformed (reported on the element).</summary>
    private static List<string>? ReadCertificatePolicies(PqcX509ChainElement element)
    {
        if (element.Certificate.GetExtension(CertificatePoliciesOid) is not { } extension)
        {
            return null;
        }

        try
        {
            return ParseCertificatePolicies(extension.RawData);
        }
        catch (AsnContentException e)
        {
            element.Add(X509ChainStatusFlags.InvalidExtension, $"The certificatePolicies extension is invalid: {e.Message}");
            return null;
        }
    }

    internal static List<string> ParseCertificatePolicies(byte[] value)
    {
        var reader = new AsnReader(value, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        var policies = new List<string>();
        while (sequence.HasData)
        {
            var information = sequence.ReadSequence();
            string policy = information.ReadObjectIdentifier();
            if (information.HasData)
            {
                // policyQualifiers: SEQUENCE OF PolicyQualifierInfo { policyQualifierId, qualifier ANY }. Informational.
                var qualifiers = information.ReadSequence();
                while (qualifiers.HasData)
                {
                    var qualifier = qualifiers.ReadSequence();
                    qualifier.ReadObjectIdentifier();
                    qualifier.ReadEncodedValue();
                    qualifier.ThrowIfNotEmpty();
                }
            }

            information.ThrowIfNotEmpty();
            if (policies.Contains(policy))
            {
                throw new AsnContentException($"The policy {policy} appears more than once.");
            }

            policies.Add(policy);
        }

        if (policies.Count == 0)
        {
            throw new AsnContentException("certificatePolicies must not be empty.");
        }

        return policies;
    }

    /// <summary>The mappings of policyMappings, or null if absent or invalid (reported on the element).</summary>
    private static List<(string IssuerDomain, string SubjectDomain)>? ReadPolicyMappings(PqcX509ChainElement element)
    {
        if (element.Certificate.GetExtension(PolicyMappingsOid) is not { } extension)
        {
            return null;
        }

        List<(string IssuerDomain, string SubjectDomain)> mappings = [];
        try
        {
            var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            while (sequence.HasData)
            {
                var mapping = sequence.ReadSequence();
                mappings.Add((mapping.ReadObjectIdentifier(), mapping.ReadObjectIdentifier()));
                mapping.ThrowIfNotEmpty();
            }

            if (mappings.Count == 0)
            {
                throw new AsnContentException("policyMappings must not be empty.");
            }
        }
        catch (AsnContentException e)
        {
            element.Add(X509ChainStatusFlags.InvalidPolicyConstraints, $"The policyMappings extension is invalid: {e.Message}");
            return null;
        }

        // 6.1.4 (a).
        if (mappings.Any(m => m.IssuerDomain == AnyPolicy || m.SubjectDomain == AnyPolicy))
        {
            element.Add(X509ChainStatusFlags.InvalidPolicyConstraints, "The policyMappings extension maps to or from anyPolicy.");
            return null;
        }

        return mappings;
    }

    /// <summary>policyConstraints, or null if absent or invalid (reported on the element).</summary>
    private static (int? RequireExplicitPolicy, int? InhibitPolicyMapping)? ReadPolicyConstraints(PqcX509ChainElement element)
    {
        if (element.Certificate.GetExtension(PolicyConstraintsOid) is not { } extension)
        {
            return null;
        }

        try
        {
            var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            int? requireExplicit = null, inhibitMapping = null;
            var requireTag = new Asn1Tag(TagClass.ContextSpecific, 0);
            var inhibitTag = new Asn1Tag(TagClass.ContextSpecific, 1);
            if (sequence.HasData && sequence.PeekTag().HasSameClassAndValue(requireTag))
            {
                requireExplicit = ReadSkipCerts(sequence, requireTag);
            }

            if (sequence.HasData && sequence.PeekTag().HasSameClassAndValue(inhibitTag))
            {
                inhibitMapping = ReadSkipCerts(sequence, inhibitTag);
            }

            sequence.ThrowIfNotEmpty();
            if (requireExplicit is null && inhibitMapping is null)
            {
                throw new AsnContentException("policyConstraints must not be an empty sequence.");
            }

            return (requireExplicit, inhibitMapping);
        }
        catch (AsnContentException e)
        {
            element.Add(X509ChainStatusFlags.InvalidPolicyConstraints, $"The policyConstraints extension is invalid: {e.Message}");
            return null;
        }
    }

    /// <summary>inhibitAnyPolicy SkipCerts, or null if absent or invalid (reported on the element).</summary>
    private static int? ReadInhibitAnyPolicy(PqcX509ChainElement element)
    {
        if (element.Certificate.GetExtension(InhibitAnyPolicyOid) is not { } extension)
        {
            return null;
        }

        try
        {
            var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
            int skipCerts = ReadSkipCerts(reader, Asn1Tag.Integer);
            reader.ThrowIfNotEmpty();
            return skipCerts;
        }
        catch (AsnContentException e)
        {
            element.Add(X509ChainStatusFlags.InvalidPolicyConstraints, $"The inhibitAnyPolicy extension is invalid: {e.Message}");
            return null;
        }
    }

    /// <summary>SkipCerts ::= INTEGER (0..MAX); values beyond int.MaxValue are clamped (they cannot matter).</summary>
    private static int ReadSkipCerts(AsnReader reader, Asn1Tag tag)
    {
        BigInteger value = reader.ReadInteger(tag);
        if (value.Sign < 0)
        {
            throw new AsnContentException("SkipCerts must not be negative.");
        }

        return value > int.MaxValue ? int.MaxValue : (int)value;
    }
}
