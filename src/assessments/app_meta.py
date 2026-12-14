"""Assessments app metadata for project composition.

Five items, in the order the work runs in: the controls that ask, the explorer that asks of the
configuration directly, what the controls found, where those findings get FIXED, and the
experimental shelf. The Findings item names two routes
rather than one per domain - the domain pages route on a slug, so the list cannot fall behind
the way the old Device Configuration item did, which drifted six tabs behind because this file
is nowhere near the one you edit when adding a tab.
"""


URL_MOUNT = {
    "prefix": "assessments/",
    "module": "assessments.urls",
}

SIDEBAR_SECTION = [
    {
        "label": "Assessments",
        "active_names": {
            "assessment_findings_summary",
            "assessment_findings_domain",
            "assessment_remediation_index",
            "assessment_remediation_group",
            "assessment_downloads",
            "assessment_catalog_list",
            "assessment_catalog_apply",
            "assessment_catalog_create_from_current",
            "assessment_catalog_download",
            "assessment_catalog_seed_download",
            "assessment_system",
            "assessment_catalog_refresh_seed",
            "assessment_control_run_findings",
            "assessment_control_list",
            "assessment_control_detail",
            "assessment_control_create",
            "assessment_control_update",
            "assessment_control_delete",
            "assessment_control_query_create",
            "assessment_control_query_update",
            "assessment_control_query_import",
            "assessment_control_query_delete",
        },
        "items": [
            {
                "label": "Controls",
                "href": "/assessments/controls/",
                "icon": "list-checks",
                "active_names": {
                    "assessment_catalog_list",
                    "assessment_catalog_apply",
                    "assessment_catalog_create_from_current",
                    "assessment_catalog_download",
                    "assessment_catalog_seed_download",
                    "assessment_system",
                    "assessment_catalog_refresh_seed",
                    "assessment_control_run_findings",
                    "assessment_control_list",
                    "assessment_control_detail",
                    "assessment_control_create",
                    "assessment_control_update",
                    "assessment_control_delete",
                    "assessment_control_query_create",
                    "assessment_control_query_update",
                    "assessment_control_query_import",
                    "assessment_control_query_delete",
                },
            },
            {
                #: Querying the configuration, organised the way the PAN-OS web interface is.
                #: It shows EVERY object of a type, including the ones nothing is wrong with,
                #: which is the case the deleted device tabs used to answer. Findings, below,
                #: reports only what the controls concluded.
                #:
                #: "Explorer" rather than "Configuration": the label has to separate this item
                #: from Findings, and both are about the configuration - what differs is that
                #: this one ASKS and that one reports. "Configuration" also carried a gear,
                #: which is the universal glyph for application settings, so it pointed at the
                #: System page instead. An eye, for a surface you look through.
                "label": "Explorer",
                "href": "/assessments/configuration/",
                "icon": "eye",
                "active_names": {
                    "assessment_configuration_index",
                    "assessment_configuration_object",
                },
            },
            {
                #: What the controls found, laid out exactly as the engineer-detail workbook
                #: lays it out - the same table, from `artifacts.build_findings_table`. Last
                #: of the three because that is the order the work runs in: the controls ask,
                #: the configuration answers, the findings are what came of it.
                "label": "Findings",
                "href": "/assessments/findings/",
                "icon": "flag",
                "active_names": {
                    "assessment_findings_summary",
                    "assessment_findings_domain",
                },
            },
            {
                #: The findings folded by the place a change is made: one row per rule
                #: DEFINITION, with the places it is in force on and what one change clears.
                #: Security-rule controls only so far; the plan for the rest is in
                #: OptivEdgeProbe at scratch/plan-remediation-points-2026-11-03.md.
                #:
                #: Its own top-level item rather than a rail entry under Explorer: that rail is
                #: one item per PAN-OS object, each carrying a vendor screen path and a search
                #: model, and a remediation point is neither an object nor a screen. Beside
                #: Findings because it is the same findings asked a different question - not
                #: "what is wrong" but "where do I go and what does one trip fix".
                #:
                #: `clipboard-check` of the nineteen vendored icons: a list of work, checked
                #: off. `wand-sparkles` was the alternative and says magic rather than labour.
                "label": "Remediation",
                "href": "/assessments/remediation/",
                "icon": "clipboard-check",
                "active_names": {
                    "assessment_remediation_index",
                    "assessment_remediation_group",
                },
            },
            {
                #: Built deliverables, kept until deleted. Its own item because a build runs in
                #: the background and is collected later, from anywhere - not only from the
                #: Findings page that offers the button.
                "label": "Downloads",
                "href": "/assessments/downloads/",
                #: Shipped by OptivEdge from 01ad75d. An older OptivEdge lacks it, and an icon the
                #: lucide tag cannot find breaks every page drawing the sidebar - so this needs
                #: that OptivEdge or later, which `@main` provides.
                "icon": "download",
                "active_names": {
                    "assessment_downloads",
                },
            },
        ],
    },
    {
        # Collapsed until clicked: the shelf is for things that are not part of the assessment
        # workflow, and a heading is a cheaper way to say so than three items competing with
        # the ones above. Integrations contributes Notes to this same heading - the shell
        # merges sections by label - and `order` keeps the merged section last, since
        # Integrations is installed first and would otherwise decide where it lands.
        "label": "Experimental",
        "collapsible": True,
        "order": 100,
        "active_names": {
            "assessment_security_rule_plain_language",
            "assessment_query_writer",
            "assessment_query_writer_settings",
        },
        "items": [
            {
                "label": "AI Query Writer",
                "href": "/assessments/query-writer/",
                "icon": "wand-sparkles",
                "active_names": {
                    "assessment_security_rule_plain_language",
                    "assessment_query_writer",
                },
            },
            {
                "label": "Query Writer Settings",
                "href": "/assessments/query-writer/settings/",
                # `settings`, not `key-round`: the OptivEdge icon set has 19 icons and a
                # name it does not hold raises FileNotFoundError when the page renders.
                "icon": "settings",
                "active_names": {
                    "assessment_query_writer_settings",
                },
            },
        ],
    },
]
