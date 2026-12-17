# Network Perimeter, Private Service Connect, Private DNS, Secure Web Proxy, and Cloud Armor
# Pure Vertex AI Agent Runtime topology in us-central1 (zero Cloud Run subnets/connectors).

resource "google_compute_network" "personal_finance_vpc" {
  name                    = "vpc-personal-finance-${var.region}"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "subnet_psc_agents" {
  name                     = "subnet-psc-agents"
  region                   = var.region
  network                  = google_compute_network.personal_finance_vpc.id
  ip_cidr_range            = "10.20.0.0/24"
  private_ip_google_access = true
}

resource "google_compute_subnetwork" "subnet_data_private" {
  name                     = "subnet-data-private"
  region                   = var.region
  network                  = google_compute_network.personal_finance_vpc.id
  ip_cidr_range            = "10.20.1.0/24"
  private_ip_google_access = true
}

resource "google_compute_subnetwork" "subnet_swp_proxy" {
  name          = "subnet-swp-proxy"
  region        = var.region
  network       = google_compute_network.personal_finance_vpc.id
  ip_cidr_range = "10.20.2.0/24"
  purpose       = "REGIONAL_MANAGED_PROXY"
  role          = "ACTIVE"
}

resource "google_compute_global_address" "private_service_range" {
  name          = "psa-personal-finance-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 20
  network       = google_compute_network.personal_finance_vpc.id
}

resource "google_service_networking_connection" "private_vpc_connection" {
  network                 = google_compute_network.personal_finance_vpc.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_service_range.name]
}

resource "google_compute_network_attachment" "agent_runtime_psc" {
  name                  = "psc-agent-runtime-${var.region}"
  region                = var.region
  connection_preference = "ACCEPT_AUTOMATIC"
  subnetworks           = [google_compute_subnetwork.subnet_psc_agents.self_link]
}

resource "google_compute_firewall" "default_deny_egress" {
  name               = "fw-personal-finance-deny-all-egress"
  network            = google_compute_network.personal_finance_vpc.name
  direction          = "EGRESS"
  priority           = 65534
  destination_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }
}

resource "google_compute_firewall" "allow_restricted_vip_egress" {
  name               = "fw-personal-finance-allow-restricted-vip"
  network            = google_compute_network.personal_finance_vpc.name
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = ["199.36.153.4/30"]

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

resource "google_dns_managed_zone" "restricted_googleapis" {
  name        = "zone-restricted-googleapis"
  dns_name    = "googleapis.com."
  visibility  = "private"
  description = "Routes Google API traffic strictly to restricted.googleapis.com inside us-central1."

  private_visibility_config {
    networks {
      network_url = google_compute_network.personal_finance_vpc.id
    }
  }
}

resource "google_dns_record_set" "restricted_googleapis_a" {
  name         = "restricted.googleapis.com."
  managed_zone = google_dns_managed_zone.restricted_googleapis.name
  type         = "A"
  ttl          = 300
  rrdatas      = ["199.36.153.4", "199.36.153.5", "199.36.153.6", "199.36.153.7"]
}

resource "google_dns_record_set" "restricted_googleapis_cname" {
  name         = "*.googleapis.com."
  managed_zone = google_dns_managed_zone.restricted_googleapis.name
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["restricted.googleapis.com."]
}

resource "google_compute_router" "swp_router" {
  name    = "router-personal-finance-${var.region}"
  region  = var.region
  network = google_compute_network.personal_finance_vpc.id
}

resource "google_compute_router_nat" "swp_nat" {
  name                               = "nat-personal-finance-${var.region}"
  router                             = google_compute_router.swp_router.name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "LIST_OF_SUBNETWORKS"

  subnetwork {
    name                    = google_compute_subnetwork.subnet_swp_proxy.id
    source_ip_ranges_to_nat = ["ALL_IP_RANGES"]
  }
}

resource "google_network_security_gateway_security_policy" "swp_policy" {
  provider    = google-beta
  name        = "swp-policy-personal-finance"
  location    = var.region
  description = "Domain allow-list for Google Drive, Sheets, and OAuth egress via Secure Web Proxy."
}

resource "google_network_security_gateway_security_policy_rule" "swp_allow_google_workspace" {
  provider                = google-beta
  name                    = "allow-google-workspace-hosts"
  location                = var.region
  gateway_security_policy = google_network_security_gateway_security_policy.swp_policy.name
  enabled                 = true
  priority                = 100
  session_matcher         = "host() in ['www.googleapis.com', 'sheets.googleapis.com', 'oauth2.googleapis.com']"
  basic_profile           = "ALLOW"
}

resource "google_compute_security_policy" "cloud_armor_ingress" {
  name        = "ca-personal-finance-ingress"
  description = "Path allow-list and default-deny WAF policy for Drive and Gate 1 / Gate 2 webhooks."

  rule {
    action   = "allow"
    priority = 1000
    match {
      expr {
        expression = "request.path.matches('^/webhooks/(drive|gate1|gate2)$')"
      }
    }
  }

  rule {
    action   = "deny(403)"
    priority = 2147483647
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }
}
