```
Hunter Rebeiro

[@greypiperr]
[Piper Security]
```

# Content Overview

1) Terminology

2) Infrastructure and Functionality

3) Fields

4) Resource Record Inspection

5) Security Considerations


# Understanding the Terminology

- Hostname – Alphanumerical identifier for an endpoint assigned to a domain
- DNS Query – Message crafted by a client for a DNS server to receive an answer to the
    indicated ‘question’
- Resource Record – File containing information pertinent to a domain
- DNS Recursive Resolver – Continues processing client requests by querying up the chain
- DNS Local Resolver - Processes initial client request and returns DNS information upon query
    chain completion
- DNS Resolver Cache – Structure in svchost.exe address space containing records of previously
    queried hosts until cleared, TTL is reached, or system is rebooted
- DNS Zone – Organizational unit defining the name servers that are authoritative to a given
    namespace and any adjacent components
- Hosts File – Text document used to map hostnames to IP addresses; this is checked before the
    resolver cache when DnsQuery (windns.h) is called (assuming the DNS_QUERY_NO_HOSTS_FILE flag
    is not set)
- Name Server
    - Root Server – Holds records for TLD servers
    - TLD – Holds records for all names within a TLD (.com for example)
    - Authoritative Name Server – Holds records for all names in its respective zone

See: ![RFC 8499]()


# Infrastructure and Functionality

## Topology

![topology](https://github.com/greypiper/PiperSecurityResources/blob/main/resources/images/tacklingdns/Topology.png)

## DNS Resource Records

There are many record types, but here are a few common ones:

- A – Contains the IPv4 address for a given (sub)domain name
- AAAA – Contains the IPv6 address for a given (sub)domain name
- CNAME – Used for linking A or AAAA records to a subdomain
- Alias – Similar to CNAME, but can be used to link root domains together
- MX – Record used for pointing email to the mail server
- NS – Contains information on nameservers for given domain
- PTR – Inverse of A record, which is used to lookup (pointer) a domain associated with
    a provided IP address
- SOA – Defines the start of authority for a zone
    - Contains primary nameserver, last updated time, and other important information
- TXT – May contain any information (255 character limit)
    - Used for many purposes
    - SPF - Verifies email servers to mitigate domain impersonation (deprecated, use
       TXT)


# DNS Record and Query Fields

- Time to Live (TTL) – Specifies the time that a record may be stored in a
    resolver cache before expiring and requiring a new retrieval request
       - If set to 0, record will not be cached
- Type – Specifies the resource record purpose (MX, A, etc.)
- QType – Specifies purpose of DNS query
    - [All Types; Type is superset to Qtype]
    - AXFR – Zone transfer
    - * - All records


#Response Codes

![responsecodes](https://github.com/greypiper/PiperSecurityResources/blob/main/resources/images/tacklingdns/response.png)

- This chart is from RFC 2929, which
    explains the various response
    codes that may be received as
    result of a given DNS request
- Most of these will not come up in
    day-to-day operations, but making
    a mental note of where to
    reference them can be of use when
    troubleshooting unfamiliar
    infrastructure – or otherwise
    performing recon


# Passive DNS

- Passive DNS in a nutshell, is a system of databases that archive DNS
    records for future reference. This form of caching is not central to
    functionality of DNS and does not adhere to the standard – and therefore
    can ignore enforcement of TTL
- Services like CIRCL, Robtex, and Risk IQ offer access to these databases in
    analyst friendly formats
- This may help significantly when researching potentially malicious
    infrastructure
- Some tools, such as Gigamon ThreatINSIGHT, offer PDNS as a service for
    internal sensors
       - This is useful for not only tracking rogue assets, but historical
          resolution for poorly documented (but approved) infrastructure


# RISK IQ

![riskiq1](https://github.com/greypiper/PiperSecurityResources/blob/main/resources/images/tacklingdns/riskiq.png)
![riskiq2](https://github.com/greypiper/PiperSecurityResources/blob/main/resources/images/tacklingdns/risk2.png)
![riskiq3](https://github.com/greypiper/PiperSecurityResources/blob/main/resources/images/tacklingdns/risk3.png)
![riskiq4](https://github.com/greypiper/PiperSecurityResources/blob/main/resources/images/tacklingdns/risk4.png)



# AXFR (Zone Transfer)

![axfr](https://github.com/greypiper/PiperSecurityResources/blob/main/resources/images/tacklingdns/axfr.png)

- UDP is utilized by default, but data greater than 512 bytes must be
    transferred using TCP
- TCP is used for AXFR Zone Transfers
- AXFR transmission begins series of messages containing records – starting
    and ending with the SOA
- Query response header values:


# Security Considerations

## TXT Records

![txtrec](https://github.com/greypiper/PiperSecurityResources/blob/main/resources/images/tacklingdns/txtrecord.png)

- Usage
    - TXT records are self explanatory; they are used for holding text
    - Limited to 255 characters
    - The problem with this, is that they can hold anything in textual form
       - SPF
       - Commands
       - B64 encoded binary (split into multiple records)



![b64snip](https://github.com/greypiper/PiperSecurityResources/blob/main/resources/images/tacklingdns/b64snip.png)




- Over the Wire
    - Standard TXT record response for google.com à
    - Snippet of b64 encoded binary data in response


## Fast Flux

- Low TTL
    - TTL values can be low for legitimate reasons, but will also be used in conjunction
       with C2 infrastructure to mitigate the threat of IP blocking or server takedowns
    - As mentioned earlier, values of 0 will not allow for records to be cached
    - While 0 is often not the value used, Fast Flux revolves around low values in order to
       serve IP addresses in a round-robin cycle
- Over the Wire:
    - Rapid DNS queries
    - Responses with low TTL values
    - Resolutions of different IP address upon expiration
    - All three of these in tandem over an observed period
- Recommendation
    - Sinkhole DNS queries in lieu of IP blocking when possible


## Zone Transfer

- Enumeration
    - The primary concern of a zone transfer being initiated is the unveiling of sensitive
       hosts that may be given considerably less focus from security, as they are non-prod or
       underdevelopment
    - Zone transfers can provide a significant amount of intel regarding operations and
       current product/service usage – helping a threat actor narrow down targets for
       exploitation attempts
- Over the Wire
    - Transfers will follow the order of:
       - SOA record
       - Other relevant records for zone
       - SOA record
    - Any non-trusted hosts – especially if unidentified – should not be initiating zone
       transfers
- Recommendation
    - Disallow anonymous hosts from initiating a zone transfer
    - Do not store internal/private records on publicly available DNS server
    - Investigate unusual hosts performing a zone transfer


## Direct Query

- Internal Resolver Bypass
    - Directly querying a public resolver opens the door to numerous security concerns
       - Will not generate logging of user related queries
       - Blackholed and otherwise ‘filtered’ domains can be resolved
       - Allows for easy C2 tunneling
- Over the Wire
    - Direct querying is normal DNS activity to a public resolver
    - Due to split VPN/VPN disengagement, activity may not be observable
- Recommendation
    - Keep as much DNS traffic to indirect querying as possible
    - Utilize host logging to fill in gaps




# References and Additional Reading

- Keys in DNS
- RFC 8499 - DNS Terminology (ietf.org)
- RFC 1034 - Domain names - concepts and facilities (ietf.org)
- RFC 1123 - Requirements for Internet Hosts - Application and
- Re: [openpgp] The DANE draft (ietf.org)