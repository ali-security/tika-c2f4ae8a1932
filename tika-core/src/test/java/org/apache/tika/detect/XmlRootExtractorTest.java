/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tika.detect;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import javax.xml.namespace.QName;

import org.apache.tika.metadata.Metadata;
import org.apache.tika.mime.MediaType;
import org.apache.tika.mime.MimeTypes;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import org.junit.Test;

/**
 * Test cases for the {@link XmlRootExtractor} class.
 *
 * @see <a href="https://nvd.nist.gov/vuln/detail/CVE-2018-11761">CVE-2018-11761</a>
 */
public class XmlRootExtractorTest {

    private static final String SVG_NS = "http://www.w3.org/2000/svg";

    private static final String SVG = "<?xml version=\"1.0\"?>\n" +
            "<svg xmlns=\"" + SVG_NS + "\" width=\"10\" height=\"10\"/>";

    //the attributes of the root element are expanded before the root element is reported:
    //three levels of nested entities cause 1 + 10 + 100 = 111 entity expansions
    private static final String SVG_NESTED_ENTITY_EXPANSION = "<?xml version=\"1.0\"?>\n" +
            "<!DOCTYPE svg [\n" +
            " <!ENTITY lol \"lol\">\n" +
            " <!ENTITY lol1 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n" +
            " <!ENTITY lol2 \"&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;\">\n" +
            "]>\n" +
            "<svg xmlns=\"" + SVG_NS + "\" title=\"&lol2;\" width=\"10\" height=\"10\"/>";

    @Test
    public void testExtractRootElement() throws Exception {
        XmlRootExtractor extractor = new XmlRootExtractor();
        assertEquals(new QName(SVG_NS, "svg"), extractor.extractRootElement(bytes(SVG)));
        assertEquals(new QName(SVG_NS, "svg"),
                extractor.extractRootElement(new ByteArrayInputStream(bytes(SVG))));
    }

    //CVE-2018-11761
    @Test(timeout = 60000)
    public void testEntityExpansionLimit() throws Exception {
        XmlRootExtractor extractor = new XmlRootExtractor();
        assertNull(extractor.extractRootElement(bytes(SVG_NESTED_ENTITY_EXPANSION)));
        assertNull(extractor.extractRootElement(new ByteArrayInputStream(bytes(SVG_NESTED_ENTITY_EXPANSION))));
    }

    //CVE-2018-11761: mime detection parses the root element of untrusted xml
    @Test(timeout = 60000)
    public void testMimeTypesEntityExpansionLimit() throws Exception {
        MimeTypes mimeTypes = MimeTypes.getDefaultMimeTypes();
        assertEquals(MediaType.image("svg+xml"),
                mimeTypes.detect(new ByteArrayInputStream(bytes(SVG)), new Metadata()));
        //the root element can't be extracted, so the document is downgraded to text/plain
        assertEquals(MediaType.TEXT_PLAIN,
                mimeTypes.detect(new ByteArrayInputStream(bytes(SVG_NESTED_ENTITY_EXPANSION)), new Metadata()));
    }

    private static byte[] bytes(String xml) {
        return xml.getBytes(StandardCharsets.UTF_8);
    }
}
