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
package org.apache.tika.sax;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.apache.tika.metadata.Metadata;
import org.junit.Test;
import org.xml.sax.SAXException;

/**
 * Regression tests for regular expression denial of service (CVE-2022-30126)
 * in {@link StandardsText} and {@link StandardsExtractingContentHandler}.
 */
public class StandardsTextReDoSTest {

    private static final long TIMEOUT = 30000;

    /**
     * A header number made of a long run of digits that is not followed by a
     * blank used to make the header expression backtrack exponentially.
     */
    @Test(timeout = TIMEOUT)
    public void testHeaderNumberingDoesNotBacktrack() {
        String text = "1." + repeat("1", 64) + "x";
        assertTrue(StandardsText.extractStandardReferences(text, 0).isEmpty());

        text = "1." + repeat("1", 64) + " not an uppercase header";
        assertTrue(StandardsText.extractStandardReferences(text, 0).isEmpty());

        text = "1." + repeat("12.", 40) + repeat("3", 40) + "\t-";
        assertTrue(StandardsText.extractStandardReferences(text, 0).isEmpty());
    }

    /**
     * A long run of uppercase letters used to make the organization and
     * identifier expressions backtrack polynomially on every start position.
     */
    @Test(timeout = TIMEOUT)
    public void testLongUppercaseRunDoesNotBacktrack() {
        String text = repeat("A", 10000);
        assertTrue(StandardsText.extractStandardReferences(text, 0).isEmpty());

        text = "ANSI/" + repeat("B", 10000);
        assertTrue(StandardsText.extractStandardReferences(text, 0).isEmpty());

        text = "(" + repeat("C", 10000) + ") ";
        assertTrue(StandardsText.extractStandardReferences(text, 0).isEmpty());
    }

    @Test(timeout = TIMEOUT)
    public void testHandlerDoesNotBacktrack() throws SAXException {
        Metadata metadata = new Metadata();
        StandardsExtractingContentHandler handler =
                new StandardsExtractingContentHandler(new ToTextContentHandler(), metadata);
        handler.startDocument();
        characters(handler, "1." + repeat("1", 64) + "x\n");
        characters(handler, repeat("A", 10000));
        handler.endDocument();
        assertEquals(0,
                metadata.getValues(StandardsExtractingContentHandler.STANDARD_REFERENCES).length);
    }

    /**
     * Headers must still be detected, so that references found within the
     * "Applicable Documents" section get a higher score.
     */
    @Test(timeout = TIMEOUT)
    public void testApplicableDocumentsHeader() {
        String text = "1. SCOPE\n\nThis covers ANSI/TIA 568 cabling.\n\n"
                + "2.1 APPLICABLE DOCUMENTS\n\nThe following: ANSI/TIA 222-G apply.\n\n"
                + "3. GENERAL REQUIREMENTS\n\nnothing";

        List<String> all = toStrings(StandardsText.extractStandardReferences(text, 0));
        assertTrue(all.toString(), all.contains("ANSI/TIA 568"));
        assertTrue(all.toString(), all.contains("ANSI/TIA 222-G"));

        List<String> applicable = toStrings(StandardsText.extractStandardReferences(text, 0.75));
        assertEquals(1, applicable.size());
        assertEquals("ANSI/TIA 222-G", applicable.get(0));
    }

    @Test(timeout = TIMEOUT)
    public void testDefaultMaxBufferLength() throws SAXException {
        String padding = repeat(" ", 100000);
        String text = "FIPS 140-2" + padding + "ANSI/TIA 222-G";

        Metadata metadata = new Metadata();
        ToTextContentHandler wrapped = new ToTextContentHandler();
        StandardsExtractingContentHandler handler =
                new StandardsExtractingContentHandler(wrapped, metadata);
        parse(handler, text);
        String[] refs = metadata.getValues(StandardsExtractingContentHandler.STANDARD_REFERENCES);
        assertEquals(1, refs.length);
        assertEquals("FIPS 140-2", refs[0]);
        // the decorated handler still receives the whole text
        assertEquals(text, wrapped.toString());

        metadata = new Metadata();
        wrapped = new ToTextContentHandler();
        handler = new StandardsExtractingContentHandler(wrapped, metadata);
        handler.setMaxBufferLength(-1);
        parse(handler, text);
        refs = metadata.getValues(StandardsExtractingContentHandler.STANDARD_REFERENCES);
        assertEquals(2, refs.length);
        assertEquals("FIPS 140-2", refs[0]);
        assertEquals("ANSI/TIA 222-G", refs[1]);
        assertEquals(text, wrapped.toString());
    }

    @Test(timeout = TIMEOUT)
    public void testMaxBufferLength() throws SAXException {
        Metadata metadata = new Metadata();
        ToTextContentHandler wrapped = new ToTextContentHandler();
        StandardsExtractingContentHandler handler =
                new StandardsExtractingContentHandler(wrapped, metadata);
        handler.setMaxBufferLength(20);

        handler.startDocument();
        characters(handler, "ANSI/TIA 222-G ");
        characters(handler, "ANSI/TIA 568 ");
        characters(handler, "FIPS 140-2 ");
        handler.endDocument();

        String[] refs = metadata.getValues(StandardsExtractingContentHandler.STANDARD_REFERENCES);
        assertEquals(1, refs.length);
        assertEquals("ANSI/TIA 222-G", refs[0]);
        assertEquals("ANSI/TIA 222-G ANSI/TIA 568 FIPS 140-2 ", wrapped.toString());
    }

    private static void parse(StandardsExtractingContentHandler handler, String text)
            throws SAXException {
        handler.startDocument();
        characters(handler, text);
        handler.endDocument();
    }

    private static void characters(StandardsExtractingContentHandler handler, String text)
            throws SAXException {
        char[] ch = ("#" + text + "#").toCharArray();
        handler.characters(ch, 1, text.length());
    }

    private static List<String> toStrings(List<StandardReference> references) {
        List<String> strings = new ArrayList<String>();
        for (StandardReference reference : references) {
            strings.add(reference.toString());
        }
        return strings;
    }

    private static String repeat(String s, int count) {
        StringBuilder sb = new StringBuilder(s.length() * count);
        for (int i = 0; i < count; i++) {
            sb.append(s);
        }
        return sb.toString();
    }
}
