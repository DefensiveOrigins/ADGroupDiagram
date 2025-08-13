using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.DirectoryServices;
using System.DirectoryServices.AccountManagement;
using System.IO;
using System.Linq;
using System.Text;

// Alias to disambiguate DirectoryEntry
using DirectoryEntry = System.DirectoryServices.DirectoryEntry;

namespace ADGroupGrapher
{
    class Program
    {
        private sealed class GroupInfo
        {
            public string SamAccountName { get; set; } = "";
            public string DistinguishedName { get; set; } = "";
            public int ImmediateUserCount { get; set; }
            public int ImmediateGroupCount { get; set; }
        }

        private sealed class UserInfo
        {
            public string SamAccountName { get; set; } = "";
            public string DisplayName { get; set; } = "";
            public string DistinguishedName { get; set; } = "";
        }

        static int Main(string[] args)
        {
            bool includeUsers = args.Any(a =>
                string.Equals(a, "--include-users", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a, "-u", StringComparison.OrdinalIgnoreCase));

            if (args.Any(a => a is "-h" or "/?" or "--help"))
            {
                Console.WriteLine("Usage: ADGroupGrapher.exe [--include-users|-u]");
                Console.WriteLine("Creates ad-groups.dot, ad-groups.png (if Graphviz available), and ad-groups.html.");
                return 0;
            }

            Console.WriteLine("Enumerating Active Directory groups using current user context...");
            Console.WriteLine(includeUsers
                ? "Option: include users in graph (immediate group members only)."
                : "Option: groups only (default).");

            try
            {
                var graph = BuildGroupGraph(includeUsers);

                Console.WriteLine($"Found {graph.Groups.Count} groups and {graph.GroupEdges.Count} group→group relationships.");
                if (includeUsers)
                    Console.WriteLine($"Included {graph.Users.Count} users and {graph.GroupUserEdges.Count} group→user memberships.");

                // Write DOT
                var dotPath = Path.GetFullPath("ad-groups.dot");
                File.WriteAllText(dotPath, BuildDot(graph, includeUsers), new UTF8Encoding(false));
                Console.WriteLine($"Wrote DOT: {dotPath}");

                // Try to render PNG via Graphviz (optional)
                var pngPath = Path.GetFullPath("ad-groups.png");
                if (TryRunGraphviz(dotPath, pngPath))
                {
                    Console.WriteLine($"Wrote PNG: {pngPath}");
                }
                else
                {
                    Console.WriteLine("Graphviz (dot.exe) not found on PATH. Skipping PNG render.");
                }

                // Portable HTML viewer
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

        private sealed class GraphData
        {
            public Dictionary<string, GroupInfo> Groups { get; } = new(StringComparer.OrdinalIgnoreCase);
            public HashSet<(string From, string To)> GroupEdges { get; } = new(new EdgeComparer());
            public HashSet<(string From, string To)> CycleEdges { get; } = new(new EdgeComparer());

            // Only populated if includeUsers = true
            public Dictionary<string, UserInfo> Users { get; } = new(StringComparer.OrdinalIgnoreCase);
            public HashSet<(string Group, string User)> GroupUserEdges { get; } = new(new EdgeComparerGU());
        }

        private static GraphData BuildGroupGraph(bool includeUsers)
        {
            var result = new GraphData();

            using var ctx = new PrincipalContext(ContextType.Domain);
            var groupQuery = new GroupPrincipal(ctx);
            using var searcher = new PrincipalSearcher(groupQuery);
            var groupPrincipals = searcher.FindAll().OfType<GroupPrincipal>().ToList();

            int processed = 0;
            foreach (var gp in groupPrincipals)
            {
                processed++;
                if (processed % 250 == 0)
                    Console.WriteLine($"Processing groups... {processed}/{groupPrincipals.Count}");

                var nodeId = StableGroupId(gp);
                if (!result.Groups.ContainsKey(nodeId))
                {
                    result.Groups[nodeId] = new GroupInfo
                    {
                        SamAccountName = gp.SamAccountName ?? nodeId,
                        DistinguishedName = gp.DistinguishedName ?? ""
                    };
                }

                int userCount = 0;
                int groupCount = 0;

                foreach (var member in gp.Members)
                {
                    try
                    {
                        if (string.Equals(member.StructuralObjectClass, "group", StringComparison.OrdinalIgnoreCase))
                        {
                            groupCount++;

                            var childId = MemberPrincipalToGroupId(member);
                            if (childId != null)
                            {
                                result.GroupEdges.Add((nodeId, childId));
                                if (!result.Groups.ContainsKey(childId))
                                {
                                    result.Groups[childId] = new GroupInfo
                                    {
                                        SamAccountName = member.SamAccountName ?? childId,
                                        DistinguishedName = (member as Principal)?.DistinguishedName ?? ""
                                    };
                                }
                            }
                        }
                        else
                        {
                            userCount++;

                            if (includeUsers)
                            {
                                // Build user node and group→user edge (immediate only)
                                var (userId, userInfo) = MemberPrincipalToUser(member);
                                if (userId != null)
                                {
                                    if (!result.Users.ContainsKey(userId))
                                        result.Users[userId] = userInfo!;
                                    result.GroupUserEdges.Add((nodeId, userId));
                                }
                            }
                        }
                    }
                    catch
                    {
                        // Ignore unreadable/edge-case objects
                    }
                    finally
                    {
                        member.Dispose();
                    }
                }

                result.Groups[nodeId].ImmediateUserCount = userCount;
                result.Groups[nodeId].ImmediateGroupCount = groupCount;

                gp.Dispose();
            }

            // Cycle detection across group→group edges only
            result.CycleEdges.UnionWith(DetectCycleEdges(result.Groups.Keys, result.GroupEdges));
            return result;
        }

        private static string StableGroupId(GroupPrincipal gp)
        {
            if (!string.IsNullOrWhiteSpace(gp.SamAccountName))
                return gp.SamAccountName;
            if (gp.Sid != null)
                return gp.Sid.Value;
            return gp.Guid?.ToString("D") ?? Guid.NewGuid().ToString("N");
        }

        private static string? MemberPrincipalToGroupId(Principal member)
        {
            try
            {
                if (member is GroupPrincipal mg)
                {
                    return !string.IsNullOrWhiteSpace(mg.SamAccountName)
                        ? mg.SamAccountName
                        : (mg.Sid != null ? mg.Sid.Value : mg.Guid?.ToString("D"));
                }

                if (member.StructuralObjectClass?.Equals("group", StringComparison.OrdinalIgnoreCase) == true)
                {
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
            catch { }
            return null;
        }

        private static (string? UserId, UserInfo? Info) MemberPrincipalToUser(Principal member)
        {
            try
            {
                // Try properties via DirectoryEntry for speed/flexibility
                var de = member.GetUnderlyingObject() as DirectoryEntry;
                string? sam = null, display = null, dn = (member as Principal)?.DistinguishedName ?? "";

                if (de != null)
                {
                    sam = de.Properties["sAMAccountName"]?.Value as string;
                    display = de.Properties["displayName"]?.Value as string;
                    // fallbacks if needed
                    if (string.IsNullOrWhiteSpace(sam))
                        sam = (member as UserPrincipal)?.SamAccountName ?? member.SamAccountName ?? member.Guid?.ToString("D");
                }
                else
                {
                    sam = (member as UserPrincipal)?.SamAccountName ?? member.SamAccountName ?? member.Guid?.ToString("D");
                    display = (member as UserPrincipal)?.DisplayName;
                }

                if (string.IsNullOrWhiteSpace(sam))
                {
                    // Last-ditch SID
                    if (member.Sid != null) sam = member.Sid.Value;
                }

                if (string.IsNullOrWhiteSpace(sam))
                    return (null, null);

                var info = new UserInfo
                {
                    SamAccountName = sam!,
                    DisplayName = display ?? "",
                    DistinguishedName = dn
                };
                return (sam, info);
            }
            catch
            {
                return (null, null);
            }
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
                            cycleEdges.Add((u, v)); // back-edge
                        }
                    }
                }

                onStack.Remove(u);
            }

            foreach (var n in nodes)
                if (!visited.Contains(n))
                    Dfs(n);

            return cycleEdges;
        }

        private static string BuildDot(GraphData g, bool includeUsers)
        {
            var sb = new StringBuilder();
            sb.AppendLine("digraph ADGroups {");
            sb.AppendLine("  graph [rankdir=LR, overlap=false, splines=true];");
            sb.AppendLine("  node  [fontname=\"Segoe UI\", fontsize=10];");
            sb.AppendLine("  edge  [color=\"gray40\"];");

            // Group nodes (boxes)
            sb.AppendLine("  // Group nodes");
            foreach (var kv in g.Groups.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
            {
                var id = DotId(kv.Key);
                var gi = kv.Value;
                string label = $"{Escape(gi.SamAccountName)}\\nUsers: {gi.ImmediateUserCount}  Groups: {gi.ImmediateGroupCount}";
                sb.AppendLine($"  {id} [shape=box, style=filled, fillcolor=\"lightgray\", label=\"{label}\"];");
            }

            // Optional user nodes (ellipses)
            if (includeUsers && g.Users.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("  // User nodes");
                foreach (var kv in g.Users.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
                {
                    var id = DotId(kv.Key);
                    var ui = kv.Value;
                    var disp = string.IsNullOrWhiteSpace(ui.DisplayName) ? "" : $"\\n{Escape(ui.DisplayName)}";
                    var label = $"{Escape(ui.SamAccountName)}{disp}";
                    sb.AppendLine($"  {id} [shape=ellipse, style=filled, fillcolor=\"white\", label=\"{label}\"];");
                }
            }

            // Group→Group edges (with cycles in red)
            sb.AppendLine();
            sb.AppendLine("  // Group→Group edges");
            foreach (var e in g.GroupEdges)
            {
                string from = DotId(e.From);
                string to = DotId(e.To);
                if (g.CycleEdges.Contains(e))
                    sb.AppendLine($"  {from} -> {to} [color=\"red\", penwidth=2];");
                else
                    sb.AppendLine($"  {from} -> {to};");
            }

            // Optional Group→User edges (dashed)
            if (includeUsers && g.GroupUserEdges.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("  // Group→User edges (immediate membership)");
                foreach (var e in g.GroupUserEdges)
                {
                    string from = DotId(e.Group);
                    string to = DotId(e.User);
                    sb.AppendLine($"  {from} -> {to} [style=dashed, color=\"gray55\"];");
                }
            }

            sb.AppendLine("}");
            return sb.ToString();
        }

        private static string DotId(string raw) => "\"" + Escape(raw) + "\"";

        private static string Escape(string s) =>
            s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n").Replace("\r", "");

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
                p.WaitForExit(20000);
                return p.ExitCode == 0 && File.Exists(pngPath);
            }
            catch { return false; }
        }

        private static string BuildHtmlViewer(string dot)
        {
            var escapedDot = dot.Replace("\\", "\\\\").Replace("`", "\\`");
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
      position: fixed; bottom: 8px; left: 12px; background: #fff7cc; padding: 6px 10px;
      border: 1px solid #e6d98b; border-radius: 6px; font-family: Segoe UI, sans-serif; font-size: 12px;
    }}
  </style>
</head>
<body>
  <div id=""graph""></div>
  <div class=""note"">Red edges: circular group nesting. Dashed edges: group→user membership.</div>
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

        private sealed class EdgeComparerGU : IEqualityComparer<(string Group, string User)>
        {
            public bool Equals((string Group, string User) x, (string Group, string User) y)
                => StringComparer.OrdinalIgnoreCase.Equals(x.Group, y.Group) &&
                   StringComparer.OrdinalIgnoreCase.Equals(x.User, y.User);
            public int GetHashCode((string Group, string User) obj)
                => StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Group) * 397 ^
                   StringComparer.OrdinalIgnoreCase.GetHashCode(obj.User);
        }
    }
}
