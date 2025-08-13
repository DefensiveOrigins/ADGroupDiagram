using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.DirectoryServices;
using System.DirectoryServices.AccountManagement;
using System.IO;
using System.Linq;
using System.Reflection.PortableExecutable;
using System.Text;
using DirectoryEntry = System.DirectoryServices.DirectoryEntry;


namespace ADGroupGrapher
{
    class Program
    {
        // Node info we want to show on the graph
        private sealed class GroupInfo
        {
            public string SamAccountName { get; set; } = "";
            public string DistinguishedName { get; set; } = "";
            public int ImmediateUserCount { get; set; }
            public int ImmediateGroupCount { get; set; }
        }

        static int Main(string[] args)
        {
            Console.WriteLine("Enumerating Active Directory groups using current user context...");
            try
            {
                var (groups, edges, cycleEdges) = BuildGroupGraph();
                Console.WriteLine($"Found {groups.Count} groups and {edges.Count} group→group relationships.");

                // Write DOT
                var dotPath = Path.GetFullPath("ad-groups.dot");
                File.WriteAllText(dotPath, BuildDot(groups, edges, cycleEdges), new UTF8Encoding(false));
                Console.WriteLine($"Wrote DOT: {dotPath}");

                // Try to render PNG via Graphviz (optional)
                var pngPath = Path.GetFullPath("ad-groups.png");
                if (TryRunGraphviz(dotPath, pngPath))
                {
                    Console.WriteLine($"Wrote PNG: {pngPath}");
                }
                else
                {
                    Console.WriteLine("Graphviz not found (dot.exe). Skipping PNG render.");
                }

                // Write a portable HTML viewer that renders the DOT in-browser via Viz.js CDN
                var htmlPath = Path.GetFullPath("ad-groups.html");
                File.WriteAllText(htmlPath, BuildHtmlViewer(File.ReadAllText(dotPath, Encoding.UTF8)), new UTF8Encoding(false));
                Console.WriteLine($"Wrote HTML viewer: {htmlPath}");
                Console.WriteLine("Open the HTML file in a browser to view the graph if PNG was not produced.");

                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("ERROR: " + ex.Message);
                Console.Error.WriteLine(ex);
                return 1;
            }
        }

        /// <summary>
        /// Enumerates all groups and builds adjacency + detects cycle edges.
        /// </summary>
        private static (Dictionary<string, GroupInfo> Groups,
                        HashSet<(string From, string To)> Edges,
                        HashSet<(string From, string To)> CycleEdges)
            BuildGroupGraph()
        {
            // Use the current domain context
            using var ctx = new PrincipalContext(ContextType.Domain);

            // Search for all groups
            var groupQuery = new GroupPrincipal(ctx);
            using var searcher = new PrincipalSearcher(groupQuery);

            var groupPrincipals = searcher.FindAll().OfType<GroupPrincipal>().ToList();

            // Index groups by SID/Name for stable IDs
            // We'll use sAMAccountName as node id when available, else fall back to SID/Guid
            var groups = new Dictionary<string, GroupInfo>(StringComparer.OrdinalIgnoreCase);
            var edges = new HashSet<(string From, string To)>(new EdgeComparer());

            int processed = 0;
            foreach (var gp in groupPrincipals)
            {
                processed++;
                if (processed % 250 == 0)
                    Console.WriteLine($"Processing groups... {processed}/{groupPrincipals.Count}");

                var nodeId = StableGroupId(gp);
                if (!groups.ContainsKey(nodeId))
                {
                    groups[nodeId] = new GroupInfo
                    {
                        SamAccountName = gp.SamAccountName ?? nodeId,
                        DistinguishedName = gp.DistinguishedName ?? ""
                    };
                }

                // Count immediate members (no recursion)
                int userCount = 0;
                int groupCount = 0;

                // gp.Members is immediate only; GetMembers(true) would recurse
                foreach (var member in gp.Members)
                {
                    try
                    {
                        // Distinguish between users and groups via structural class
                        if (member.StructuralObjectClass?.Equals("group", StringComparison.OrdinalIgnoreCase) == true)
                        {
                            groupCount++;

                            // Relationship: gp -> nested group
                            string childId = MemberPrincipalToGroupId(member);
                            if (childId != null)
                            {
                                edges.Add((nodeId, childId));
                                // Ensure child exists in dictionary (may not have been iterated yet)
                                if (!groups.ContainsKey(childId))
                                {
                                    groups[childId] = new GroupInfo
                                    {
                                        SamAccountName = member.SamAccountName ?? childId,
                                        DistinguishedName = (member as Principal)?.DistinguishedName ?? ""
                                    };
                                }
                            }
                        }
                        else
                        {
                            // Assume non-group -> treat as user/device/etc.
                            userCount++;
                        }
                    }
                    catch
                    {
                        // Ignore edge-case objects we can't read
                    }
                    finally
                    {
                        member.Dispose();
                    }
                }

                groups[nodeId].ImmediateUserCount = userCount;
                groups[nodeId].ImmediateGroupCount = groupCount;

                gp.Dispose();
            }

            // Detect cycles (edges that participate in cycles)
            var cycleEdges = DetectCycleEdges(groups.Keys, edges);

            return (groups, edges, cycleEdges);
        }

        private static string StableGroupId(GroupPrincipal gp)
        {
            // Prefer sAMAccountName; if null, fall back to SID or Guid
            if (!string.IsNullOrWhiteSpace(gp.SamAccountName))
                return gp.SamAccountName;

            if (gp.Sid != null)
                return gp.Sid.Value;

            return gp.Guid?.ToString("D") ?? Guid.NewGuid().ToString("N");
        }

        private static string? MemberPrincipalToGroupId(Principal member)
        {
            // Try to map a member Principal (that is a group) to a stable id
            try
            {
                if (member is GroupPrincipal mg)
                {
                    return !string.IsNullOrWhiteSpace(mg.SamAccountName)
                        ? mg.SamAccountName
                        : (mg.Sid != null ? mg.Sid.Value : mg.Guid?.ToString("D"));
                }

                // Sometimes Principal is not typed; check StructuralObjectClass then bind
                if (member.StructuralObjectClass?.Equals("group", StringComparison.OrdinalIgnoreCase) == true)
                {
                    // Rebind as DirectoryEntry to read sAMAccountName quickly
                    var de = member.GetUnderlyingObject() as DirectoryEntry;
                    if (de != null)
                    {
                        var sam = de.Properties["sAMAccountName"]?.Value as string;
                        if (!string.IsNullOrWhiteSpace(sam))
                            return sam;

                        var objectSid = de.Properties["objectSid"]?.Value;
                        if (objectSid is byte[] sidBytes)
                        {
                            var sid = new System.Security.Principal.SecurityIdentifier(sidBytes, 0).Value;
                            return sid;
                        }
                    }

                    return member.Guid?.ToString("D");
                }
            }
            catch
            {
                // Ignore read issues
            }

            return null;
        }

        private static HashSet<(string From, string To)> DetectCycleEdges(
            IEnumerable<string> nodes,
            HashSet<(string From, string To)> edges)
        {
            var adj = nodes.ToDictionary(n => n, n => new List<string>(), StringComparer.OrdinalIgnoreCase);
            foreach (var e in edges)
            {
                if (!adj.ContainsKey(e.From)) adj[e.From] = new List<string>();
                adj[e.From].Add(e.To);
            }

            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var onStack = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var cycleEdges = new HashSet<(string From, string To)>(new EdgeComparer());

            void Dfs(string u)
            {
                visited.Add(u);
                onStack.Add(u);

                if (adj.TryGetValue(u, out var nbrs))
                {
                    foreach (var v in nbrs)
                    {
                        if (!visited.Contains(v))
                        {
                            Dfs(v);
                        }
                        else if (onStack.Contains(v))
                        {
                            // Back-edge u->v is part of a cycle
                            cycleEdges.Add((u, v));
                        }
                    }
                }

                onStack.Remove(u);
            }

            foreach (var n in nodes)
            {
                if (!visited.Contains(n))
                    Dfs(n);
            }

            return cycleEdges;
        }

        private static string BuildDot(
            Dictionary<string, GroupInfo> groups,
            HashSet<(string From, string To)> edges,
            HashSet<(string From, string To)> cycleEdges)
        {
            // Keep it readable; if you have huge domains consider pruning or splitting per OU.
            var sb = new StringBuilder();
            sb.AppendLine("digraph ADGroups {");
            sb.AppendLine("  graph [rankdir=LR, overlap=false, splines=true];");
            sb.AppendLine("  node  [shape=box, style=filled, fillcolor=\"lightgray\", fontname=\"Segoe UI\", fontsize=10];");
            sb.AppendLine("  edge  [color=\"gray40\"];");

            // Nodes
            foreach (var kv in groups.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
            {
                var id = DotId(kv.Key);
                var g = kv.Value;
                string label = $"{Escape(g.SamAccountName)}\\nUsers: {g.ImmediateUserCount}  Groups: {g.ImmediateGroupCount}";
                sb.AppendLine($"  {id} [label=\"{label}\"];");
            }

            // Edges
            foreach (var e in edges)
            {
                string from = DotId(e.From);
                string to = DotId(e.To);
                if (cycleEdges.Contains(e))
                {
                    sb.AppendLine($"  {from} -> {to} [color=\"red\", penwidth=2];");
                }
                else
                {
                    sb.AppendLine($"  {from} -> {to};");
                }
            }

            sb.AppendLine("}");
            return sb.ToString();
        }

        private static string DotId(string raw)
        {
            // Quote the id to avoid DOT identifier issues
            return "\"" + Escape(raw) + "\"";
        }

        private static string Escape(string s)
        {
            return s
                .Replace("\\", "\\\\")
                .Replace("\"", "\\\"")
                .Replace("\n", "\\n")
                .Replace("\r", "");
        }

        private static bool TryRunGraphviz(string dotPath, string pngPath)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "dot",
                    Arguments = $"-Tpng \"{dotPath}\" -o \"{pngPath}\"",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                using var p = Process.Start(psi);
                if (p == null) return false;
                p.WaitForExit(20000); // 20s timeout

                return p.ExitCode == 0 && File.Exists(pngPath);
            }
            catch
            {
                return false;
            }
        }

        private static string BuildHtmlViewer(string dot)
        {
            // Minimal HTML that pulls Viz.js from CDN to render our DOT in-browser.
            // If you need fully-offline viewing, keep the PNG or host viz.js locally.
            var escapedDot = dot
                .Replace("\\", "\\\\")
                .Replace("`", "\\`");

            return $@"<!doctype html>
<html>
<head>
  <meta charset=""utf-8"">
  <title>AD Group Graph</title>
  <meta http-equiv=""X-UA-Compatible"" content=""IE=edge""/>
  <style>
    html, body {{ height: 100%; margin: 0; }}
    #graph {{ width: 100%; height: 100%; overflow: auto; }}
    .note {{
      position: fixed; bottom: 8px; left: 12px; background: #fff7cc; padding: 6px 10px; border: 1px solid #e6d98b; border-radius: 6px; font-family: Segoe UI, sans-serif; font-size: 12px;
    }}
  </style>
</head>
<body>
  <div id=""graph""></div>
  <div class=""note"">Red edges indicate circular (cyclic) group nesting.</div>
  <script src=""https://cdn.jsdelivr.net/npm/viz.js@2.1.2/viz.js""></script>
  <script src=""https://cdn.jsdelivr.net/npm/viz.js@2.1.2/full.render.js""></script>
  <script>
    const dot = `{escapedDot}`;
    const viz = new Viz();
    viz.renderSVGElement(dot).then(el => {{
      document.getElementById('graph').appendChild(el);
    }}).catch(err => {{
      document.getElementById('graph').innerText = 'Failed to render graph: ' + err;
    }});
  </script>
</body>
</html>";
        }

        private sealed class EdgeComparer : IEqualityComparer<(string From, string To)>
        {
            public bool Equals((string From, string To) x, (string From, string To) y)
                => StringComparer.OrdinalIgnoreCase.Equals(x.From, y.From) &&
                   StringComparer.OrdinalIgnoreCase.Equals(x.To, y.To);

            public int GetHashCode((string From, string To) obj)
                => StringComparer.OrdinalIgnoreCase.GetHashCode(obj.From) * 397 ^
                   StringComparer.OrdinalIgnoreCase.GetHashCode(obj.To);
        }
    }
}
