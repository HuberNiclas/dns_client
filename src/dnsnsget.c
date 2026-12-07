
#define _POSIX_C_SOURCE 200112L

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>

#include "dns.h"
#include "dnsnsget.h"

#define DNS_PORT "53"
#define DNS_PACKET_MAX 4096

static int encode_dns_name(unsigned char *packet, size_t capacity, size_t *offset, const char *hostname)
{
    const char *label = hostname;

    if (hostname == NULL || hostname[0] == '\0')
        return -1;

    while (*label != '\0')
    {
        const char *dot = strchr(label, '.');
        size_t len = dot ? (size_t)(dot - label) : strlen(label);

        if (len == 0 || len > 63)
            return -1;

        if (*offset + 1 + len >= capacity)
            return -1;

        packet[(*offset)++] = (unsigned char)len;
        memcpy(packet + *offset, label, len);
        *offset += len;

        if (dot == NULL)
            break;

        label = dot + 1;

        if (*label == '\0')
            break;
    }

    if (*offset >= capacity)
        return -1;

    packet[(*offset)++] = 0;
    return 0;
}

int dnsnsget(const char *hostname, const char *nameserver)
{
    unsigned char packet[DNS_PACKET_MAX] = {0};
    unsigned char response[DNS_PACKET_MAX];

    size_t packet_len = 0;
    ssize_t received;
    int sockfd;

    struct addrinfo hints = {0};
    struct addrinfo *server = NULL;

    if (hostname == NULL || nameserver == NULL)
        return EXIT_FAILURE;

    /*
     * 1. Nameserver-Adresse für UDP-Port 53 ermitteln.
     */
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;

    int result = getaddrinfo(nameserver, DNS_PORT, &hints, &server);

    if (result != 0)
    {
        fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(result));
        return EXIT_FAILURE;
    }

    /*
     * 2. UDP-Socket erstellen.
     */
    sockfd = socket(server->ai_family, server->ai_socktype, server->ai_protocol);

    if (sockfd == -1)
    {
        perror("socket");
        freeaddrinfo(server);
        return EXIT_FAILURE;
    }

    /*
     * 3. DNS-Header aufbauen.
     */
    struct dnsheader header;

    uint16_t id = (uint16_t)((uint64_t)time(NULL) ^ (uint64_t)getpid());

    header.transaction_id = htons(id);
    header.flags = htons(STANDARD_QUERY_FLAGS);
    header.question_count = htons(1);
    header.answer_rr_count = htons(0);
    header.nameserver_rr_count = htons(0);
    header.additional_rr_count = htons(0);

    memcpy(packet, &header, sizeof(header));
    packet_len = sizeof(header);

    /*
     * 4. Question: Domainname + Type NS + Class IN.
     */
    if (encode_dns_name(packet, sizeof(packet), &packet_len, hostname) != 0)
    {
        fprintf(stderr, "Invalid hostname.\n");
        close(sockfd);
        freeaddrinfo(server);
        return EXIT_FAILURE;
    }

    if (packet_len + 4 > sizeof(packet))
    {
        fprintf(stderr, "DNS packet too large.\n");
        close(sockfd);
        freeaddrinfo(server);
        return EXIT_FAILURE;
    }

    uint16_t qtype = htons(2);  /* NS */
    uint16_t qclass = htons(1); /* IN */

    memcpy(packet + packet_len, &qtype, sizeof(qtype));
    packet_len += sizeof(qtype);

    memcpy(packet + packet_len, &qclass, sizeof(qclass));
    packet_len += sizeof(qclass);

    /*
     * 5. DNS-Query senden.
     */
    if (sendto(sockfd, packet, packet_len, 0, server->ai_addr, server->ai_addrlen) == -1)
    {
        perror("sendto");
        close(sockfd);
        freeaddrinfo(server);
        return EXIT_FAILURE;
    }

    printf("DNS-NS-Anfrage: %s via %s\n", hostname, nameserver);

    /*
     * 6. Antwort abwarten.
     */
    received = recvfrom(sockfd, response, sizeof(response), 0, NULL, NULL);

    if (received == -1)
    {
        perror("recvfrom");
        close(sockfd);
        freeaddrinfo(server);
        return EXIT_FAILURE;
    }

    /*
     * 7. Antwortheader prüfen.
     */
    if ((size_t)received < sizeof(struct dnsheader))
    {
        fprintf(stderr, "DNS response too short.\n");
        close(sockfd);
        freeaddrinfo(server);
        return EXIT_FAILURE;
    }

    struct dnsheader response_header;
    memcpy(&response_header, response, sizeof(response_header));

    uint16_t response_id = ntohs(response_header.transaction_id);

    if (response_id != id)
    {
        fprintf(stderr, "Wrong transaction ID: expected %u, got %u\n", (unsigned int)id, (unsigned int)response_id);
        close(sockfd);
        freeaddrinfo(server);
        return EXIT_FAILURE;
    }

    uint16_t flags = ntohs(response_header.flags);

    if ((flags & 0x8000) == 0)
    {
        fprintf(stderr, "Packet is not a DNS response.\n");
        close(sockfd);
        freeaddrinfo(server);
        return EXIT_FAILURE;
    }

    printf("DNS-Antwort (ID %u):\n", (unsigned int)response_id);

    /*
     * 8. Antwort mithilfe der bereitgestellten Bibliothek ausgeben.
     */
    print_dns_answers(response, (size_t)received);

    close(sockfd);
    freeaddrinfo(server);

    return EXIT_SUCCESS;
}
