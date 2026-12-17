import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    """Rename the Contact model to Correspondent, in the code only.

    "Contact" now names the address book kept by the Contacts app. The table
    and its columns keep their names: nothing is written to the database.
    """

    dependencies = [
        ("core", "0039_contact_is_suggested"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            state_operations=[
                migrations.RenameModel(old_name="Contact", new_name="Correspondent"),
                migrations.AlterModelOptions(
                    name="correspondent",
                    options={
                        "verbose_name": "correspondent",
                        "verbose_name_plural": "correspondents",
                    },
                ),
                migrations.AlterField(
                    model_name="correspondent",
                    name="mailbox",
                    field=models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="correspondents",
                        to="core.mailbox",
                    ),
                ),
                migrations.RenameField(
                    model_name="mailbox", old_name="contact", new_name="own_correspondent"
                ),
                migrations.AlterField(
                    model_name="mailbox",
                    name="own_correspondent",
                    field=models.ForeignKey(
                        blank=True,
                        db_column="contact_id",
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="mailboxes",
                        to="core.correspondent",
                    ),
                ),
                migrations.RenameField(
                    model_name="messagerecipient", old_name="contact", new_name="correspondent"
                ),
                migrations.AlterField(
                    model_name="messagerecipient",
                    name="correspondent",
                    field=models.ForeignKey(
                        db_column="contact_id",
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="messages",
                        to="core.correspondent",
                    ),
                ),
            ],
            database_operations=[],
        ),
    ]
