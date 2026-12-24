from django.db import migrations


def migrate_ip_reputation(apps, schema_editor):
    """Copy each non-empty IOC.ip_reputation into an ip_reputation tag.

    The old field does not record where a value came from, so the source
    is picked from the lists GreedyBear keeps: an IP in the Tor exit node
    table gets "tor", an IP in the mass scanner table gets "maltrail",
    everything else came from T-Pot and gets "listbot".
    """
    schema_editor.execute(
        """
        INSERT INTO greedybear_tag (ioc_id, "key", value, source, added)
        SELECT
            ioc.id,
            'ip_reputation',
            ioc.ip_reputation,
            CASE
                WHEN ioc.ip_reputation = 'tor exit'
                    AND EXISTS (SELECT 1 FROM greedybear_torexitnode tor WHERE host(tor.ip_address) = ioc.name)
                    THEN 'tor'
                WHEN ioc.ip_reputation = 'mass scanner'
                    AND EXISTS (SELECT 1 FROM greedybear_massscanner ms WHERE host(ms.ip_address) = ioc.name)
                    THEN 'maltrail'
                ELSE 'listbot'
            END,
            ioc.last_seen
        FROM greedybear_ioc ioc
        WHERE ioc.ip_reputation <> ''
        ON CONFLICT DO NOTHING
        """
    )


def noop(apps, schema_editor):
    """No reverse. The source column still holds the data at this point."""


class Migration(migrations.Migration):
    dependencies = [
        ("greedybear", "0077_extractionrun"),
    ]

    operations = [
        migrations.RunPython(migrate_ip_reputation, reverse_code=noop),
    ]
