namespace NvdClient;

/// <summary>
/// Strongly typed query parameters for the NVD CVE History API v2.0.
/// </summary>
public class CveHistoryQueryParameters
{
    /// <summary>
    /// Filter history events by the CVE identifiers.
    /// </summary>
    public string[]? CveIDs { get; set; }

    /// <summary>
    /// Filter by one history event name.
    /// </summary>
    public string? EventName { get; set; }

    /// <summary>
    /// Start of the required change-date range.
    /// </summary>
    public DateTime? ChangeStartDate { get; set; }

    /// <summary>
    /// End of the required change-date range.
    /// </summary>
    public DateTime? ChangeEndDate { get; set; }

    /// <summary>
    /// Number of results per page.
    /// </summary>
    public int? ResultsPerPage { get; set; }

    /// <summary>
    /// Zero-based index for pagination.
    /// </summary>
    public int? StartIndex { get; set; }
}
