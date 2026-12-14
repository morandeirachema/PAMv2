-- Fixed in v0.3.1: the index of sessions and runs (0093) never counted the
-- SSH gateway's refusals of a target (session.denied), so a search for
-- refused connections to an ssh, tcp, winrm or telnet target found none. The
-- reading of a trail row now counts them; the index is emptied and its
-- high-water mark reset, and the start that applies this builds it again from
-- the whole trail, as the first start after 0093 did.
TRUNCATE session_index;
UPDATE session_index_state SET through = 0;
