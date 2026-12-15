using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Optimizer;

internal static class SecurityRegressionTests {
    private static int checks;
    private static void Check(bool value, string name)
    {
        if (!value) throw new Exception(name);
        checks++;
        Console.WriteLine("PASS " + name);
    }

    private sealed class Handler : HttpMessageHandler {
        internal int Calls;
        internal Func<HttpRequestMessage, HttpResponseMessage> Reply;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Calls++;
            return Task.FromResult(Reply(request));
        }
    }

    private static HttpResponseMessage Redirect(string location)
    {
        var response = new HttpResponseMessage(HttpStatusCode.Found);
        response.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);
        return response;
    }

    private static async Task RejectAsync(Handler handler, string url, string path, string name)
    {
        bool rejected = false;
        using (var client = new HttpClient(handler))
        {
            try { await SecureDownload.DownloadAsync(client, new Uri(url), path, null); }
            catch (Exception ex)
            {
                if (!(ex is InvalidOperationException || ex is InvalidDataException || ex is HttpRequestException)) throw;
                rejected = true;
            }
        }
        Check(rejected && !File.Exists(path), name);
    }

    private static async Task Run(string folder, string signed)
    {
        string path = Path.Combine(folder, "download.part");
        var handler = new Handler { Reply = r => new HttpResponseMessage(HttpStatusCode.OK) };
        await RejectAsync(handler, "http://example.test/app.exe", path, "HTTP rejected before request");
        Check(handler.Calls == 0, "HTTP never reaches transport");
        handler = new Handler { Reply = r => Redirect("http://example.test/app.exe") };
        await RejectAsync(handler, "https://example.test/start", path, "HTTPS downgrade rejected");
        Check(handler.Calls == 1, "downgrade destination never contacted");
        handler = new Handler { Reply = r => Redirect("/loop") };
        await RejectAsync(handler, "https://example.test/start", path, "redirect loop bounded");
        Check(handler.Calls == 11, "redirect limit enforced");
        handler = new Handler { Reply = r => new HttpResponseMessage(HttpStatusCode.Found) };
        await RejectAsync(handler, "https://example.test/start", path, "missing redirect location rejected");
        handler = new Handler { Reply = r => new HttpResponseMessage(HttpStatusCode.NotFound) };
        await RejectAsync(handler, "https://example.test/app.exe", path, "failed HTTP status not saved");
        handler = new Handler { Reply = r => new HttpResponseMessage(HttpStatusCode.OK) };
        await RejectAsync(handler, "https://user:password@example.test/app.exe", path, "URL credentials rejected");
        Check(handler.Calls == 0, "credential URL never reaches transport");

        long received = 0;
        handler = new Handler { Reply = r => r.RequestUri.AbsolutePath == "/start" ? Redirect("/app.exe") :
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Encoding.UTF8.GetBytes("installer")) } };
        using (var client = new HttpClient(handler))
            await SecureDownload.DownloadAsync(client, new Uri("https://example.test/start"), path, (count, total) => received = count);
        Check(File.ReadAllText(path) == "installer" && received == 9 && handler.Calls == 2, "HTTPS relative redirect and streaming progress");
        File.Delete(path);

        string unsigned = Path.Combine(folder, "unsigned.exe");
        File.WriteAllText(unsigned, "MZ unsigned executable");
        bool blocked = false;
        try { using (InstallerTrust.OpenVerified(unsigned)) { } }
        catch (InvalidDataException) { blocked = true; }
        Check(blocked, "unsigned installer blocked by Windows trust verification");
        File.Delete(unsigned); // Also proves the failure path released its lock.

        string copy = Path.Combine(folder, "signed.exe");
        File.Copy(signed, copy);
        using (InstallerTrust.OpenVerified(copy))
        {
            bool locked = false;
            try { using (new FileStream(copy, FileMode.Open, FileAccess.Write)) { } }
            catch (IOException) { locked = true; }
            Check(locked, "trusted signed file accepted and protected against replacement");
        }
        byte[] bytes = File.ReadAllBytes(copy);
        bytes[1024] ^= 1;
        File.WriteAllBytes(copy, bytes);
        blocked = false;
        try { using (InstallerTrust.OpenVerified(copy)) { } }
        catch (InvalidDataException) { blocked = true; }
        Check(blocked, "tampered signed executable rejected");
        File.Delete(copy);
    }

    public static int Main(string[] args)
    {
        try
        {
            Directory.CreateDirectory(args[0]);
            Run(args[0], args[1]).GetAwaiter().GetResult();
            Console.WriteLine(checks + " security checks passed.");
            return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
    }
}
