// ADLens - EventLogWho.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Linq;
using System.Security.Principal;
using ADLens.Core.Replication;

namespace ADLens.Live
{
    /// <summary>
    /// Runs a WhoQuery against the Security log of the originating DC (read-only, remote, no runas).
    /// Uses the current logon, or the --user credentials if given.
    /// </summary>
    public static class EventLogWho
    {
        /// <summary>Explains an "access denied" from the Security log in terms of the real cause (local UAC filtering vs. remote rights).</summary>
        public static string AccessDeniedHelp(string dc, Creds creds)
        {
            string shortName = (dc ?? "").Split('.')[0];
            bool local = string.Equals(shortName, Environment.MachineName, StringComparison.OrdinalIgnoreCase);
            bool elevated = false;
            try { elevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); } catch { }
            if (local && creds == null && !elevated)
                return "Access denied to the Security log on " + shortName + " - this is the computer ADLens is running on. Windows UAC gives programs that are not " +
                       "elevated a filtered token, so your Domain/Enterprise Admin rights are switched off locally. Without runas: (1) add your account to " +
                       "'Event Log Readers' (Builtin) and sign in again, or (2) run ADLens from another computer - remote reads use your full rights, or " +
                       "(3) use 'Account...' / --user with an account in Event Log Readers.";
            return "Access denied to the Security log on " + shortName + ". The account needs 'Event Log Readers' membership on that DC (or admin rights), and the DC " +
                   "must allow the 'Remote Event Log Management' firewall rules. Use 'Account...' / --user with such an account if yours has neither.";
        }

        public static List<WhoRecord> Run(WhoQuery q, string objectDn, string sam, Creds creds)
        {
            using (var session = creds == null
                ? new EventLogSession(q.Dc)
                : new EventLogSession(q.Dc, string.IsNullOrEmpty(creds.Domain) ? null : creds.Domain, creds.User, creds.Password, SessionAuthentication.Negotiate))
            {
                // A structured XML query (QueryList) needs a null path: the log is named inside the query.
                var query = new EventLogQuery(null, PathType.LogName, q.QueryXml) { Session = session };
                var list = new List<WhoRecord>();
                using (var reader = new EventLogReader(query))
                {
                    for (var rec = reader.ReadEvent(); rec != null; rec = reader.ReadEvent())
                    {
                        using (rec)
                        {
                            var w = WhoChanged.Parse(rec.ToXml());
                            if (WhoChanged.Matches(w, objectDn, sam)) list.Add(w);
                        }
                    }
                }
                return list.OrderBy(w => w.Time).ToList();
            }
        }
    }
}
