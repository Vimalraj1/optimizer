using System;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;

namespace Optimizer {
    internal static class SecureDownload {
        internal static void RequireHttps(Uri uri)
        {
            if (uri == null || !uri.IsAbsoluteUri || uri.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(uri.UserInfo))
                throw new InvalidOperationException("Installer downloads require HTTPS without URL credentials.");
        }

        internal static async Task DownloadAsync(Uri uri, string destination, Action<long, long?> progress)
        {
            using (var handler = new HttpClientHandler { AllowAutoRedirect = false })
            using (var client = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(10) })
            {
                client.DefaultRequestHeaders.UserAgent.ParseAdd("Optimizer/1.0");
                await DownloadAsync(client, uri, destination, progress);
            }
        }

        // The caller must supply a client with automatic redirects disabled.
        internal static async Task DownloadAsync(HttpClient client, Uri uri, string destination, Action<long, long?> progress)
        {
            for (int redirects = 0; ; redirects++)
            {
                RequireHttps(uri);
                using (var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead))
                {
                    int status = (int)response.StatusCode;
                    if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308)
                    {
                        if (redirects >= 10 || response.Headers.Location == null)
                            throw new InvalidDataException("Invalid or excessive installer redirects.");
                        uri = new Uri(uri, response.Headers.Location);
                        RequireHttps(uri); // Reject downgrades before sending the next request.
                        continue;
                    }

                    response.EnsureSuccessStatusCode();
                    long? total = response.Content.Headers.ContentLength;
                    using (var source = await response.Content.ReadAsStreamAsync())
                    using (var target = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        byte[] buffer = new byte[81920];
                        long received = 0;
                        int count;
                        while ((count = await source.ReadAsync(buffer, 0, buffer.Length)) > 0)
                        {
                            await target.WriteAsync(buffer, 0, count);
                            received += count;
                            if (progress != null) progress(received, total);
                        }
                        if (total.HasValue && received != total.Value)
                            throw new InvalidDataException("The installer download is incomplete.");
                    }
                    return;
                }
            }
        }
    }
}
