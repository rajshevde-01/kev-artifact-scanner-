import click
import json
from rich.console import Console
from rich.table import Table
from src.core import ScannerEngine

@click.command()
@click.option('--path', help='Path to logs or directory to scan', required=True)
@click.option('--output', help='Output JSON file path', default=None)
def main(path, output):
    console = Console()
    console.print(f"[bold blue]Starting KEV Artifact Scanner on: {path}[/bold blue]")
    
    engine = ScannerEngine(path)
    findings = engine.run()

    if not findings:
        console.print("[green]No KEV exploitation artifacts found.[/green]")
        return

    table = Table(title="Exploitation Artifacts Detected")
    table.add_column("CVE ID", style="cyan")
    table.add_column("Severity", style="magenta")
    table.add_column("File Path", style="yellow")
    
    for f in findings:
        table.add_row(f['rule_id'], f['severity'], f['file'])
    
    console.print(table)

    if output:
        with open(output, 'w') as out_file:
            json.dump(findings, out_file, indent=2)
        console.print(f"[bold green]Report saved to {output}[/bold green]")

if __name__ == '__main__':
    main()