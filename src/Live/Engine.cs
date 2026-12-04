// ADLens - Engine.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// The parallel scan engine: a small pool of read-only LDAP connections, all pinned to the SAME domain controller,
// works through a queue of independent checks. One slow check (an unindexed search in a huge domain, a DC that is busy)
// no longer holds up the others, and every check has a server-side time limit, so a scan finishes with partial results
// and a note instead of hanging.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using ADLens.Core;

namespace ADLens.Live
{
    /// <summary>One independent unit of work. It receives the worker's own connection.</summary>
    public sealed class ScanTask
    {
        public ScanTask(string name, Action<LdapSession> work) { Name = name; Work = work; }
        public string Name { get; private set; }
        public Action<LdapSession> Work { get; private set; }
    }

    public sealed class ParallelScanner : IDisposable
    {
        private readonly Creds _creds;
        private readonly ScanOptions _o;
        private readonly Action<string> _progress;
        private readonly List<LdapSession> _pool = new List<LdapSession>();
        private readonly List<string> _notes = new List<string>();
        private readonly object _gate = new object();

        /// <summary>Connects once (DC Locator picks the DC when server is null) and pins every further connection to that DC by name.</summary>
        public ParallelScanner(string server, Creds creds, ScanOptions options, Action<string> progress)
        {
            _creds = creds; _o = (options ?? new ScanOptions()).Normalised(); _progress = progress;
            Primary = new LdapSession(server, creds, _o);
            _pool.Add(Primary);
            Pinned = LdapSession.Str(Primary.RootDse("dnsHostName"), "dnsHostName") ?? server;
        }

        public LdapSession Primary { get; private set; }
        /// <summary>The DC every worker talks to (one DC = one consistent view of the directory).</summary>
        public string Pinned { get; private set; }
        public int Threads { get { return _o.Threads; } }
        public ScanOptions Options { get { return _o; } }

        /// <summary>Incomplete checks, timeouts and errors, in the order they happened.</summary>
        public List<string> Notes { get { lock (_gate) return _notes.ToList(); } }

        public void Note(string text) { lock (_gate) _notes.Add(text); }

        private void Say(string m) { if (_progress != null) try { _progress(m); } catch { } }

        /// <summary>Runs the tasks on up to Threads workers and returns when all are done. A failing task becomes a note; the others continue.</summary>
        public void Run(IList<ScanTask> tasks, string phase = null)
        {
            if (tasks == null || tasks.Count == 0) return;
            var queue = new ConcurrentQueue<ScanTask>(tasks);
            int total = tasks.Count, done = 0;
            int workers = Math.Max(1, Math.Min(_o.Threads, total));
            var sw = Stopwatch.StartNew();
            Say((phase ?? "Scanning") + ": " + total + " check(s) on " + workers + " parallel connection(s) to " + Pinned + "...");

            ThreadStart body = null;
            Func<int, LdapSession> sessionFor = i =>
            {
                lock (_gate) if (i < _pool.Count) return _pool[i];
                try
                {
                    var s = new LdapSession(Pinned, _creds, _o);
                    lock (_gate) { _pool.Add(s); return s; }
                }
                catch (Exception ex) { Note("Could not open extra connection " + (i + 1) + " to " + Pinned + ": " + ex.Message + " (continuing with fewer)."); return null; }
            };
            var threads = new List<Thread>();
            for (int w = 0; w < workers; w++)
            {
                int index = w;
                body = () =>
                {
                    var ldap = sessionFor(index);
                    if (ldap == null) return;
                    ScanTask t;
                    while (queue.TryDequeue(out t))
                    {
                        var one = Stopwatch.StartNew();
                        try { t.Work(ldap); }
                        catch (Exception ex) { Note(t.Name + ": did not finish - " + ex.Message); }
                        List<string> warn;
                        lock (ldap.Warnings) { warn = ldap.Warnings.ToList(); ldap.Warnings.Clear(); }
                        foreach (var x in warn) Note(t.Name + ": incomplete - " + x);
                        int d = Interlocked.Increment(ref done);
                        Say("[" + d + "/" + total + "] " + t.Name + " (" + one.Elapsed.TotalSeconds.ToString("0.0") + " s)");
                    }
                };
                var th = new Thread(body) { IsBackground = true, Name = "ADLens worker " + (w + 1) };
                threads.Add(th); th.Start();
            }
            foreach (var th in threads) th.Join();
            // If every extra connection failed and the primary worker died early, finish the rest on the primary connection.
            ScanTask left;
            while (queue.TryDequeue(out left))
            {
                try { left.Work(Primary); } catch (Exception ex) { Note(left.Name + ": did not finish - " + ex.Message); }
                Interlocked.Increment(ref done);
            }
            Say((phase ?? "Scanning") + ": " + total + " check(s) done in " + sw.Elapsed.TotalSeconds.ToString("0.0") + " s.");
        }

        /// <summary>Runs work on a separate thread and gives up waiting after timeout (used for SYSVOL, which can block on DFS referrals).</summary>
        public static bool RunWithTimeout(Action work, TimeSpan timeout, out Exception error)
        {
            Exception err = null;
            var th = new Thread(() => { try { work(); } catch (Exception ex) { err = ex; } }) { IsBackground = true, Name = "ADLens watchdog" };
            th.Start();
            bool ok = th.Join(timeout);
            error = err;
            return ok;
        }

        public void Dispose()
        {
            lock (_gate) { foreach (var s in _pool) try { s.Dispose(); } catch { } _pool.Clear(); }
        }
    }
}
