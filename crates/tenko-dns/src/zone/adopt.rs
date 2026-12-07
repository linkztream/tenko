//! The DNS side of a DHCP takeover: the source's A, AAAA, DHCID and PTR records of an adopted
//! lease become `dhcp` records, and a rollback puts back what nobody changed since
//! (`docs/plans/windows-takeover-plan.md` section 2.7). Package T3 of WP14.2 builds it.
