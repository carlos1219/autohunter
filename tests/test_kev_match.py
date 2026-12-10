"""Cruce CISA KEV × inventario: palabras completas y fabricante cuando el producto es genérico."""
import pytest
from ah.stages import kev_matches


@pytest.mark.parametrize("vendor,product,techs,exp", [
    # el falso positivo real: "Drupal Core" contra una web Sitecore
    ("Drupal", "Core", ["Dynatrace", "Sitecore", "Microsoft ASP.NET"], False),
    ("Drupal", "Core", ["Drupal:10.1", "PHP:8.2"], True),
    ("Microsoft", ".NET Core", ["Microsoft ASP.NET Core"], True),  # "net" es corto: pide fabricante
    ("Grafana Labs", "Grafana", ["Grafana:10.2", "Nginx"], True),
    ("Atlassian", "Confluence Server and Data Center", ["Atlassian Confluence:8.5"], True),
    ("Atlassian", "Confluence Server and Data Center", ["Atlassian Jira"], False),
    ("Apache", "HTTP Server", ["Apache HTTP Server:2.4.49"], True),
    ("Apache", "HTTP Server", ["Apache Tomcat:9.0"], False),
    ("Ivanti", "Connect Secure", ["Ivanti Connect Secure"], True),
    ("Microsoft", "Multiple Products", ["IIS:10.0", "Microsoft ASP.NET"], False),  # fabricante enorme sin producto: no
    ("Fortinet", "FortiOS", ["nginx"], False),
    ("Citrix", "NetScaler ADC", ["Citrix NetScaler ADC", "cloudflare"], True),
    # casos reales del inventario
    ("SAP", "Commerce Cloud", ["Salesforce Commerce Cloud"], False),
    ("SAP", "Commerce Cloud", ["SAP Commerce Cloud"], True),
    ("Apache", "HTTP Server", ["HTTP/3", "cloudflare"], False),
    ("IETF", "HTTP/2", ["HTTP/3", "Apache HTTP Server"], False),
    ("Microsoft", "Windows", ["Windows Server", "IIS:10.0"], False),
    ("Oracle", "Java SE", ["Java"], False),
    ("Apache", "Apache", ["Apache HTTP Server"], False),
    ("Oracle", "WebLogic Server", ["Oracle WebLogic Server:12.2"], True),
    ("Atlassian", "Confluence Server and Data Center", ["Confluence"], True),
    ("Microsoft", "Exchange Server", ["Microsoft Exchange Server"], True),
    ("Microsoft", "Exchange Server", ["Exchange"], False),
])
def test_kev_matches(vendor, product, techs, exp):
    assert kev_matches(vendor, product, techs) is exp


def test_server_header_tambien_cuenta():
    assert kev_matches("F5", "BIG-IP", ["BigIP", "F5 BIG-IP"]) is True
