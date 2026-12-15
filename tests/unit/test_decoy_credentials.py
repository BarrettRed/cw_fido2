"""Unit test for indistinguishable decoy allowCredentials responses."""

from __future__ import annotations

import os
import uuid

import cbor2
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.clock import FakeClock
from app.core.policy import b64url_decode
from app.db.models import Credential, User
from tests.unit.helpers import ALLOW_AAGUID, HEADERS


@pytest.mark.unit
def test_decoy_responses_indistinguishable(
    app: FastAPI,
    client: TestClient,
    clock: FakeClock,
) -> None:
    cred_len = 48
    dummy_cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: b"\x01" * 32, -3: b"\x02" * 32})
    now = clock.now()

    existing_names = [f"real.user.{i:02d}" for i in range(20)]
    missing_names = [f"ghost.user.{i:02d}" for i in range(20)]

    with app.state.sm() as db:
        for uname in existing_names:
            u = User(
                id=uuid.uuid4(),
                username=uname,
                display_name=uname,
                role="dispatcher",
                status="active",
                user_handle=os.urandom(32),
                created_at=now,
            )
            db.add(u)
            db.flush()
            for _ in range(2):
                db.add(
                    Credential(
                        id=uuid.uuid4(),
                        user_id=u.id,
                        credential_id=os.urandom(cred_len),
                        public_key=dummy_cose,
                        alg=-7,
                        aaguid=str(ALLOW_AAGUID),
                        sign_count=0,
                        transports=["usb", "nfc"],
                        label="tok",
                        attestation_fmt="packed",
                        backup_eligible=False,
                        created_at=now,
                    )
                )

        # Disabled user + active user with zero tokens must also receive matching decoys
        dis_u = User(
            id=uuid.uuid4(),
            username="disabled.user",
            display_name="disabled",
            role="engineer",
            status="disabled",
            user_handle=os.urandom(32),
            created_at=now,
        )
        empty_u = User(
            id=uuid.uuid4(),
            username="notokens.user",
            display_name="empty",
            role="engineer",
            status="active",
            user_handle=os.urandom(32),
            created_at=now,
        )
        db.add_all([dis_u, empty_u])
        db.commit()

    def _shape(uname: str) -> tuple[set[str], set[str], int, list[int], list[set[str]]]:
        r = client.post("/api/auth/options", json={"username": uname}, headers=HEADERS)
        assert r.status_code == 200, r.text
        body = r.json()
        pk = body["publicKey"]
        allow = pk["allowCredentials"]
        return (
            set(body.keys()),
            set(pk.keys()),
            len(allow),
            [len(b64url_decode(item["id"])) for item in allow],
            [set(item["transports"]) for item in allow],
        )

    real_shapes = [_shape(u) for u in existing_names]
    decoy_shapes = [_shape(u) for u in [*missing_names, "disabled.user", "notokens.user"]]

    ref_top, ref_pk, ref_cnt, ref_lens, ref_tr = real_shapes[0]
    assert ref_cnt == 2 and ref_lens == [cred_len, cred_len]

    for shape in real_shapes + decoy_shapes:
        top_k, pk_k, cnt, lens, trs = shape
        assert top_k == ref_top
        assert pk_k == ref_pk
        assert cnt == ref_cnt
        assert lens == ref_lens
        assert all(t and t.issubset({"usb", "nfc"}) for t in trs)
