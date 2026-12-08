/* Parser for DNS answers, print the answer part of a DNS packet */

# include <stdio.h>
# include <stdlib.h>
# include <string.h>
# include <netinet/in.h>
# include "dns.h"

m_uchar *type_a_info (m_uchar *start, size_t offset, m_uchar *end)
{
    size_t i;
    for (i=0; i<4; i++)
    {
        if (i)
        {
            printf (".");
        }
        printf ("%d", start [i + offset]);
    }
    return start + offset + 4;
}

m_uchar *type_aaaa_info (m_uchar *start, size_t offset, m_uchar *end)
{
    size_t i, j;
    for (i=0; i<8; i++)
    {
        int a = 0;
        if (i)
        {
            printf (":");
        }
        for (j=0; j<2; j++)
        {
            a <<= 8;
            a |= start [2*i+j+offset];
        }
        printf ("%04X", a);
    }
    return start + offset + 16;
}

extern m_uchar *print_dns_string (m_uchar *, size_t, m_uchar *);
extern m_uchar *print_dns_name   (m_uchar *, size_t, m_uchar *);

m_uchar *type_soa_info (m_uchar *start, size_t offset, m_uchar *end)
{
    m_uchar *next = print_dns_name (start, offset, end);
    printf (" ");
    return print_dns_name (start, next - start, end);
}

m_uchar *type_mx_info (m_uchar *start, size_t offset, m_uchar *end)
{
    m_uchar *next = start + offset;
    printf ("%d ", (next [0] << 8) | next [1]);
    return print_dns_name (start, next + 2 - start, end);
}

/* needs to be sorted by value for bsearch */
struct dns_type_s dns_type [] =
    { { "A",       1, type_a_info}
    , { "NS",      2, print_dns_name}
    , { "CNAME",   5, print_dns_name}
    , { "SOA",     6, type_soa_info}
    , { "PTR",    12, print_dns_name}
    , { "MX",     15, type_mx_info}
    , { "TXT",    16, print_dns_string}
    , { "AAAA",   28, type_aaaa_info}
    , { "SPF",    99, print_dns_string}
    };

/* find a given type in the struct above */
int find_dns_type (char *s)
{
    int i;
    for (i=0; i<sizeof (dns_type) / sizeof (struct dns_type_s); i++)
    {
        if (!strcmp (s, dns_type [i].name))
        {
            return i;
        }
    }
    return -1;
}

int dns_type_compare (const void *t1, const void *t2)
{
    const struct dns_type_s *d1 = t1, *d2 = t2;
    return (d1->val - d2->val);
}

/* lookup of dns type by type value */
struct dns_type_s *lookup_dns_type (int val)
{
    struct dns_type_s key = { "", val };
    return bsearch 
        ( &key
        , dns_type
        , sizeof (dns_type) / sizeof (struct dns_type_s)
        , sizeof (struct dns_type_s)
        , dns_type_compare
        );
}

m_uchar *_print_dns_string
    (m_uchar *start, size_t offset, m_uchar *end, int do_dot)
{
    int dot = 0;
    m_uchar *block = start + offset;
    size_t len;
    len  = block [0];
    if (block + 1 > end)
    {
        return NULL;
    }
    if (len == 0)
    {
        if (do_dot)
        {
            printf ("<Root>");
        }
        return block + 1;
    }
    while (len)
    {
        int i;
        if (do_dot && dot)
        {
            putchar ('.');
            dot = 0;
        }
        if ((len & 0xC0) == 0xC0)
        {
            _print_dns_string
                (start, ((len << 8) | block [1]) & 0x3FFF, end, do_dot);
            return block + 2;
        }
        block++;
        if (block + len > end)
        {
            return NULL;
        }
        for (i=0; i<len; i++, block++)
        {
            putchar (block [0]);
        }
        if (block >= end)
        {
            return NULL;
        }
        len = block [0];
        dot = 1;
    }
    return block + 2;
}

m_uchar *print_dns_string (m_uchar *start, size_t offset, m_uchar *end)
{
    return _print_dns_string (start, offset, end, 0);
}

m_uchar *print_dns_name (m_uchar *start, size_t offset, m_uchar *end)
{
    return _print_dns_string (start, offset, end, 1);
}

/* Skip over a given DNS string and return pointer to location after it
 */
m_uchar *skip_dns_string (m_uchar *string, m_uchar *end)
{
    size_t len;
    if (string + 1 >= end)
    {
        return NULL;
    }
    len  = string [0];
    while (len)
    {
        if (len & 0xC0)
        {
            return string + 2;
        }
        string += 1 + len;
        if (string >= end)
        {
            return NULL;
        }
        len  = string [0];
    }
    return string + 1;
}

/* Starting at a given query, skip over it and return pointer to
 * location after the query
 */
m_uchar *skip_query (m_uchar *query, m_uchar *end)
{
    m_uchar *q = skip_dns_string (query, end);
    if (q && q + 4 < end)
    {
        return q + 4;
    }
    return NULL;
}

/* Print the given DNS answer and return pointer to location after it */
m_uchar *print_dns_answer (m_uchar *start, size_t offset, m_uchar *end)
{
    m_uchar *next = print_dns_name (start, offset, end);
    struct dns_type_s *type;
    if (!next || next + 10 > end)
    {
        return NULL;
    }
    size_t len = (next [8] << 8) | next [9];
    if (next + 10 + len > end)
    {
        return NULL;
    }
    if ((next [2] << 8) | next [3] != 1)
    {
        printf ("Unknown Class\n");
        return next + 10 + len;
    }
    type = lookup_dns_type ((next [0] << 8) | next [1]);
    if (type)
    {
        printf (" %s ", type->name);
        type->method (start, next + 10 - start, next + 10 + len);
    }
    else
    {
        printf ("Unknown RR");
    }
    printf ("\n");
    return next + 10 + len;
}

void print_dns_answers (m_uchar *start, size_t size)
{
    int i;
    struct dnsheader *head = (struct dnsheader *)start;
    m_uchar *end = start + size;
    if (size < sizeof (struct dnsheader))
    {
        printf ("Truncated packet\n");
        return;
    }
    m_uchar *answer = start + sizeof (struct dnsheader);
    for (i=0; i<ntohs(head->question_count); i++)
    {
        answer = skip_query (answer, end);
        if (!answer)
        {
            printf ("No answer section\n");
            return;
        }
    }
    for (i=0; i<ntohs(head->answer_rr_count); i++)
    {
        if (!answer || answer >= end)
        {
            printf ("Truncated packet\n");
            return;
        }
        answer = print_dns_answer (start, answer - start, end);
    }
    for (i=0; i<ntohs(head->nameserver_rr_count); i++)
    {
        if (!answer || answer >= end)
        {
            printf ("Truncated packet\n");
            return;
        }
        answer = print_dns_answer (start, answer - start, end);
    }
}

