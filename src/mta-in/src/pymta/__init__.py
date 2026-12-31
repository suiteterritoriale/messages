"""
Pure-Python inbound MTA, on asyncio and the standard library.

It talks to the MDA over its REST contract (``inbound/mta/check/`` and
``inbound/mta/deliver/``) and keeps no queue: an SMTP session waits for the
delivery HTTP call and passes its outcome on to the peer.
"""
