package com.cyberguard.dashboard;

import java.util.List;

public record DashboardSummaryResponse(
        long totalProjects,
        long authorisedAssets,
        long completedScans,
        long openFindings,
        String scopeLabel,
        List<String> phaseStatusNotes
) {
}
