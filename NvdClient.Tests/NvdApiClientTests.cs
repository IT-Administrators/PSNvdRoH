using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Web;
using NvdClient;
using Xunit;

namespace NvdClient.Tests;

public class NvdApiClientTests
{
    [Fact]
    public async Task GetCveHistoryAsync_RequestsHistoryEndpointWithParameters()
    {
        var handler = new RecordingHandler();
        using var httpClient = new HttpClient(handler);
        var client = new NvdApiClient(httpClient);

        var response = await client.GetCveHistoryAsync(new CveHistoryQueryParameters
        {
            ChangeStartDate = new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            ChangeEndDate = new DateTime(2025, 1, 2, 0, 0, 0, DateTimeKind.Utc),
            CveIDs = new[] { "CVE-2025-1234", "CVE-2025-5678" },
            EventName = "Initial Analysis",
            ResultsPerPage = 100,
            StartIndex = 20
        });

        Assert.Equal("{}", response);
        Assert.NotNull(handler.RequestUri);
        Assert.Equal("/rest/json/cvehistory/2.0", handler.RequestUri.AbsolutePath);

        var query = HttpUtility.ParseQueryString(handler.RequestUri.Query);
        Assert.Equal("CVE-2025-1234,CVE-2025-5678", query["cveId"]);
        Assert.Equal("Initial Analysis", query["eventName"]);
        Assert.Equal("100", query["resultsPerPage"]);
        Assert.Equal("20", query["startIndex"]);
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public Uri RequestUri { get; private set; } = null!;

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            RequestUri = request.RequestUri;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{}")
            });
        }
    }
}
