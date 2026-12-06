using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;

namespace MiroDesk
{
    public class CloudException : Exception
    {
        public int Status;
        public CloudException(int status, string msg) : base(msg) { Status = status; }
    }

    public class Cloud : IDisposable
    {
        readonly HttpClient http;
        static Cloud() { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; }

        public Cloud(AgentConfig cfg)
        {
            var h = new HttpClientHandler();
            if (cfg.Proxy == "none") h.UseProxy = false;
            else if (!string.IsNullOrWhiteSpace(cfg.Proxy)) { h.Proxy = new WebProxy(cfg.Proxy, true); h.UseProxy = true; }
            else { h.Proxy = WebRequest.GetSystemWebProxy(); h.Proxy.Credentials = CredentialCache.DefaultCredentials; h.UseProxy = true; }
            http = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(60), BaseAddress = new Uri(cfg.Server.TrimEnd('/') + "/") };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("MiroDesk/" + Util.Version);
            if (!string.IsNullOrEmpty(cfg.Token))
            {
                http.DefaultRequestHeaders.Add("Authorization", "Bearer " + cfg.Token);
                http.DefaultRequestHeaders.Add("X-Device", cfg.Guid);
            }
        }

        public Dictionary<string, object> Post(string path, object body)
        {
            using (var content = new StringContent(Json.Write(body ?? new object()), Encoding.UTF8, "application/json"))
            {
                var r = http.PostAsync(path, content).GetAwaiter().GetResult();
                var text = r.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                Dictionary<string, object> j = null;
                try { j = Json.Obj(text); } catch { }
                if (!r.IsSuccessStatusCode) throw new CloudException((int)r.StatusCode, j != null ? Json.Str(j, "error") : "HTTP " + (int)r.StatusCode);
                if (j == null) throw new CloudException((int)r.StatusCode, "תשובה לא צפויה מהשרת (סינון / פרוקסי?)");
                return j;
            }
        }
        public byte[] GetBytes(string pathOrUrl)
        {
            var r = http.GetAsync(pathOrUrl).GetAwaiter().GetResult();
            if (!r.IsSuccessStatusCode) return null;
            return r.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
        }
        public void Dispose() { http.Dispose(); }
    }
}
