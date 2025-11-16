"""Web dashboard using Dash"""

import dash
from dash import dcc, html, Input, Output, State
import dash_bootstrap_components as dbc
import plotly.graph_objs as go
import plotly.express as px
import pandas as pd
import json
import os
from datetime import datetime
from typing import List, Dict, Any

from ..scanners import AWSScanner, AzureScanner, GCPScanner
from ..core.reporter import Reporter


class CSPMDashboard:
    """Interactive dashboard for CSPM results"""

    def __init__(self, port: int = 8050):
        self.port = port
        self.app = dash.Dash(
            __name__,
            external_stylesheets=[dbc.themes.BOOTSTRAP],
            suppress_callback_exceptions=True
        )
        self.setup_layout()
        self.setup_callbacks()

    def setup_layout(self):
        """Setup dashboard layout"""
        self.app.layout = dbc.Container([
            dbc.Row([
                dbc.Col([
                    html.H1("Cloud Security Posture Management Dashboard",
                           className="text-center mb-4 mt-4")
                ])
            ]),

            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Select Cloud Provider", className="card-title"),
                            dcc.Dropdown(
                                id='cloud-provider-dropdown',
                                options=[
                                    {'label': 'AWS', 'value': 'aws'},
                                    {'label': 'Azure', 'value': 'azure'},
                                    {'label': 'GCP', 'value': 'gcp'},
                                    {'label': 'All Providers', 'value': 'all'}
                                ],
                                value='all',
                                clearable=False
                            ),
                        ])
                    ])
                ], width=6),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Scan Actions", className="card-title"),
                            dbc.Button("Run Scan", id="run-scan-btn", color="primary", className="mr-2"),
                            dbc.Button("Refresh", id="refresh-btn", color="secondary"),
                        ])
                    ])
                ], width=6)
            ], className="mb-4"),

            # Summary Cards
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Total Findings", className="card-title"),
                            html.H2(id="total-findings", children="0", className="text-primary")
                        ])
                    ])
                ], width=3),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Critical", className="card-title"),
                            html.H2(id="critical-findings", children="0", className="text-danger")
                        ])
                    ])
                ], width=3),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("High", className="card-title"),
                            html.H2(id="high-findings", children="0", className="text-warning")
                        ])
                    ])
                ], width=3),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Risk Score", className="card-title"),
                            html.H2(id="risk-score", children="0", className="text-info")
                        ])
                    ])
                ], width=3)
            ], className="mb-4"),

            # Charts
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Severity Distribution", className="card-title"),
                            dcc.Graph(id='severity-chart')
                        ])
                    ])
                ], width=6),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Findings by Cloud Provider", className="card-title"),
                            dcc.Graph(id='cloud-provider-chart')
                        ])
                    ])
                ], width=6)
            ], className="mb-4"),

            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Compliance Status", className="card-title"),
                            dcc.Graph(id='compliance-chart')
                        ])
                    ])
                ], width=6),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Findings by Resource Type", className="card-title"),
                            dcc.Graph(id='resource-type-chart')
                        ])
                    ])
                ], width=6)
            ], className="mb-4"),

            # Findings Table
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Recent Findings", className="card-title"),
                            html.Div(id='findings-table')
                        ])
                    ])
                ])
            ], className="mb-4"),

            # Hidden div to store scan results
            html.Div(id='scan-results-store', style={'display': 'none'})

        ], fluid=True)

    def setup_callbacks(self):
        """Setup dashboard callbacks"""

        @self.app.callback(
            Output('scan-results-store', 'children'),
            [Input('run-scan-btn', 'n_clicks'),
             Input('refresh-btn', 'n_clicks')],
            [State('cloud-provider-dropdown', 'value')]
        )
        def run_scan(run_clicks, refresh_clicks, provider):
            """Run security scan"""
            # Load latest results from reports directory
            reports_dir = "reports"
            if os.path.exists(reports_dir):
                # Find latest JSON report
                json_files = [f for f in os.listdir(reports_dir) if f.endswith('.json')]
                if json_files:
                    latest_file = max(json_files, key=lambda f: os.path.getmtime(os.path.join(reports_dir, f)))
                    with open(os.path.join(reports_dir, latest_file), 'r') as f:
                        data = json.load(f)
                        return json.dumps(data)

            return json.dumps({'results': [], 'summary': {}})

        @self.app.callback(
            [Output('total-findings', 'children'),
             Output('critical-findings', 'children'),
             Output('high-findings', 'children'),
             Output('risk-score', 'children')],
            [Input('scan-results-store', 'children')]
        )
        def update_summary_cards(results_json):
            """Update summary cards"""
            if not results_json:
                return "0", "0", "0", "0"

            data = json.loads(results_json)
            summary = data.get('summary', {})

            total = summary.get('total_findings', 0)
            severity_dist = summary.get('severity_distribution', {})
            critical = severity_dist.get('CRITICAL', 0)
            high = severity_dist.get('HIGH', 0)
            risk = summary.get('risk_score', 0)

            return str(total), str(critical), str(high), f"{risk:.1f}"

        @self.app.callback(
            Output('severity-chart', 'figure'),
            [Input('scan-results-store', 'children')]
        )
        def update_severity_chart(results_json):
            """Update severity distribution chart"""
            if not results_json:
                return {}

            data = json.loads(results_json)
            summary = data.get('summary', {})
            severity_dist = summary.get('severity_distribution', {})

            df = pd.DataFrame(list(severity_dist.items()), columns=['Severity', 'Count'])

            colors = {
                'CRITICAL': '#e74c3c',
                'HIGH': '#e67e22',
                'MEDIUM': '#f39c12',
                'LOW': '#3498db',
                'INFO': '#95a5a6'
            }

            fig = px.bar(df, x='Severity', y='Count',
                        color='Severity',
                        color_discrete_map=colors,
                        title='')
            fig.update_layout(showlegend=False)

            return fig

        @self.app.callback(
            Output('cloud-provider-chart', 'figure'),
            [Input('scan-results-store', 'children')]
        )
        def update_cloud_provider_chart(results_json):
            """Update cloud provider chart"""
            if not results_json:
                return {}

            data = json.loads(results_json)
            summary = data.get('summary', {})
            by_cloud = summary.get('by_cloud_provider', {})

            df = pd.DataFrame(list(by_cloud.items()), columns=['Provider', 'Findings'])

            fig = px.pie(df, values='Findings', names='Provider', title='')

            return fig

        @self.app.callback(
            Output('compliance-chart', 'figure'),
            [Input('scan-results-store', 'children')]
        )
        def update_compliance_chart(results_json):
            """Update compliance status chart"""
            if not results_json:
                return {}

            data = json.loads(results_json)
            summary = data.get('summary', {})
            status_dist = summary.get('status_distribution', {})

            df = pd.DataFrame(list(status_dist.items()), columns=['Status', 'Count'])

            colors = {
                'PASS': '#27ae60',
                'FAIL': '#e74c3c',
                'WARNING': '#f39c12'
            }

            fig = px.bar(df, x='Status', y='Count',
                        color='Status',
                        color_discrete_map=colors,
                        title='')

            return fig

        @self.app.callback(
            Output('resource-type-chart', 'figure'),
            [Input('scan-results-store', 'children')]
        )
        def update_resource_type_chart(results_json):
            """Update resource type chart"""
            if not results_json:
                return {}

            data = json.loads(results_json)
            summary = data.get('summary', {})
            by_resource = summary.get('by_resource_type', {})

            # Get top 10 resource types
            sorted_resources = sorted(by_resource.items(), key=lambda x: x[1], reverse=True)[:10]
            df = pd.DataFrame(sorted_resources, columns=['Resource Type', 'Count'])

            fig = px.bar(df, x='Count', y='Resource Type', orientation='h', title='')

            return fig

        @self.app.callback(
            Output('findings-table', 'children'),
            [Input('scan-results-store', 'children')]
        )
        def update_findings_table(results_json):
            """Update findings table"""
            if not results_json:
                return html.P("No findings available")

            data = json.loads(results_json)
            results = data.get('results', [])

            if not results:
                return html.P("No findings available")

            # Get all findings
            all_findings = []
            for result in results:
                for finding in result.get('findings', [])[:20]:  # Limit to 20 most recent
                    all_findings.append({
                        'Cloud': result['cloud_provider'].upper(),
                        'Resource': finding['resource_id'],
                        'Type': finding['resource_type'],
                        'Severity': finding['severity'],
                        'Title': finding['title'],
                        'Status': finding['status']
                    })

            df = pd.DataFrame(all_findings)

            if df.empty:
                return html.P("No findings available")

            table = dbc.Table.from_dataframe(
                df,
                striped=True,
                bordered=True,
                hover=True,
                responsive=True,
                size='sm'
            )

            return table

    def run(self, debug: bool = False):
        """Run the dashboard"""
        print(f"\n{'='*60}")
        print(f"CSPM Dashboard starting on http://localhost:{self.port}")
        print(f"{'='*60}\n")
        self.app.run_server(debug=debug, port=self.port, host='0.0.0.0')


if __name__ == '__main__':
    dashboard = CSPMDashboard()
    dashboard.run(debug=True)
