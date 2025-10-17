#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <net/ethernet.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>


#include <pcap.h>

#define PCAP_BUF_SIZE	1024
#define PCAP_SRC_FILE	2


int icmpCount = 0;
int tcpCount = 0;
int udpCount = 0;
int dnsCount = 0;
int synCount[PCAP_BUF_SIZE];
int synIdx = 0;
char synIP[PCAP_BUF_SIZE][INET_ADDRSTRLEN];
int httpCount[PCAP_BUF_SIZE];
int httpIdx = 0;
char httpIP[PCAP_BUF_SIZE][INET_ADDRSTRLEN];

void packetHandler(u_char *userData, const struct pcap_pkthdr* pkthdr, const u_char* packet);


struct dns_header {
    uint16_t id;
    uint16_t flags;
    uint16_t qr:1;          // Query/Response (1 bit)
    uint16_t opcode:4;      // Operation Code (4 bits)
    uint16_t aa:1;          // Authoritative Answer (1 bit)
    uint16_t tc:1;          // Truncated (1 bit)
    uint16_t rd:1;          // Recursion Desired (1 bit)
    uint16_t ra:1;          // Recursion Available (1 bit)
    uint16_t z:3;           // Reserved (3 bits)
    uint16_t rcode:4;       // Response Code (4 bits)
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
};

struct dns_question {
    uint16_t *pqname;
    uint16_t qtype;
    uint16_t qclass;
};

void packetHandler(u_char *userData, const struct pcap_pkthdr* pkthdr, const u_char* packet)
{
    
    struct ether_header* ethernetHeader;
    struct tcphdr* tcpHeader;
    struct udphdr* udpHeader;
    struct dns_header* dnsHeader;
    struct dns_question* dnsQuestion;
    struct ip* ipHeader;
    char sourceIP[INET_ADDRSTRLEN];
    char *protocol;
    char destIP[INET_ADDRSTRLEN];
    u_int sourcePort, destPort;
    u_char *data;
    int dataLength = 0;
    int i;

    ethernetHeader = (struct ether_header*)packet;

    if (ntohs(ethernetHeader->ether_type) == ETHERTYPE_IP) {
        ipHeader = (struct ip*)(packet + sizeof(struct ether_header));
        inet_ntop(AF_INET, &(ipHeader->ip_src), sourceIP, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &(ipHeader->ip_dst), destIP, INET_ADDRSTRLEN);
        if (ipHeader->ip_p == IPPROTO_TCP) {
            protocol = "TCP";
            tcpCount = tcpCount + 1;
            tcpHeader = (struct tcphdr*)(packet + sizeof(struct ether_header) + sizeof(struct ip));
            sourcePort = ntohs(tcpHeader->source);
            destPort = ntohs(tcpHeader->dest);
            data = (u_char*)(packet + sizeof(struct ether_header) + sizeof(struct ip) + sizeof(struct tcphdr));
            dataLength = pkthdr->len - (sizeof(struct ether_header) + sizeof(struct ip) + sizeof(struct tcphdr));
            FILE *f = fopen("data.txt", "a"); 
            printf("[TCP] SrcIP=%s, SrcPort=%u, DstIP=%s, DstPort=%u, Proto=%s\n", sourceIP, sourcePort, destIP, destPort, protocol);
            fprintf(f, "[TCP] SrcIP=%s, SrcPort=%u, DstIP=%s, DstPort=%u, Proto=%s\n", sourceIP, sourcePort, destIP, destPort, protocol);
            fclose(f);
        } else if (ipHeader->ip_p == IPPROTO_UDP) {
            protocol = "UDP";
            udpCount = udpCount + 1;
            FILE *f = fopen("data.txt", "a"); 
            printf("[UDP] SrcIP=%s, SrcPort=%u, DstIP=%s, DstPort=%u, Proto=%s\n", sourceIP, sourcePort, destIP, destPort, protocol);
            fprintf(f, "[UDP] SrcIP=%s, SrcPort=%u, DstIP=%s, DstPort=%u, Proto=%s\n", sourceIP, sourcePort, destIP, destPort, protocol);
            fclose(f);
            udpHeader = (struct udphdr*)(packet + sizeof(struct ether_header) + sizeof(struct ip));
            sourcePort = ntohs(udpHeader->source);
            destPort = ntohs(udpHeader->dest);
            if (sourcePort == 53 || destPort == 53) {
                dnsHeader = (struct dns_header*)(packet + sizeof(struct ether_header) + sizeof(struct ip));
                dnsQuestion = (struct dns_question*)(packet + sizeof(struct ether_header) + sizeof(struct ip) + sizeof(struct dns_header));                protocol = "DNS";

                FILE *f = fopen("data.txt", "a"); 
                printf("[DNS] ID=%u, QR=%u, Opcode=%u, AA=%u, TC=%u, RD=%u, RA=%u, Z=%u, RCODE=%u, QDCOUNT=%u, ANCOUNT=%u, NSCOUNT=%u, ARCOUNT=%u, Type=%u, Class=%u\n",
                    ntohs(dnsHeader->id),
                    dnsHeader->qr,
                    dnsHeader->opcode,
                    dnsHeader->aa,
                    dnsHeader->tc,
                    dnsHeader->rd,
                    dnsHeader->ra,
                    dnsHeader->z,
                    dnsHeader->rcode,
                    ntohs(dnsHeader->qdcount),
                    ntohs(dnsHeader->ancount),
                    ntohs(dnsHeader->nscount),
                    ntohs(dnsHeader->arcount),
                    ntohs(dnsQuestion->qtype),
                    ntohs(dnsQuestion->qclass)
                );
                fprintf(f, "[DNS] ID=%u, QR=%u, Opcode=%u, AA=%u, TC=%u, RD=%u, RA=%u, Z=%u, RCODE=%u, QDCOUNT=%u, ANCOUNT=%u, NSCOUNT=%u, ARCOUNT=%u, Type=%u, Class=%u\n",
                    ntohs(dnsHeader->id),
                    dnsHeader->qr,
                    dnsHeader->opcode,
                    dnsHeader->aa,
                    dnsHeader->tc,
                    dnsHeader->rd,
                    dnsHeader->ra,
                    dnsHeader->z,
                    dnsHeader->rcode,
                    ntohs(dnsHeader->qdcount),
                    ntohs(dnsHeader->ancount),
                    ntohs(dnsHeader->nscount),
                    ntohs(dnsHeader->arcount),
                    ntohs(dnsQuestion->qtype),
                    ntohs(dnsQuestion->qclass));
                fclose(f);
                dnsCount = dnsCount + 1;
            }
        }

    }
}


int main(int argc, char *argv[]) {
    char *device;
    char error_buffer[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    int timeout_limit = 10000; /* In milliseconds */
    char source[PCAP_BUF_SIZE];
    int i, maxCountSyn = 0, maxCountHttp = 0, maxIdxSyn = 0, maxIdxHttp = 0;
    bool loop=true;
    while (loop){
        printf("Enter the network interface to capture packets (e.g., eth0, wlan0): ");
        if (fgets(source, sizeof(source), stdin) != NULL) {
            size_t len = strlen(source);
            if (len > 0 && source[len - 1] == '\n') {
                source[len - 1] = '\0'; // Remove newline character
            }
            device = source;
            loop=false;
        } else {
            fprintf(stderr, "Error reading input. Please try again.\n");
        }
        printf("You entered: %s\n", device);
        handle = pcap_open_live(
            device,
            BUFSIZ,
            0,
            timeout_limit,
            error_buffer
        );
        if (handle == NULL) {
            fprintf(stderr, "%s\n", error_buffer);
        }else{
            loop=false;
        }
    }
    pcap_loop(handle, 0, packetHandler, NULL);
    return 0;
}
